using System.Globalization;
using System.Security.Cryptography;
using EnvelopeEncryption.Cripto;
using Microsoft.Data.Sqlite;

namespace EnvelopeEncryption.Chaves;

public sealed class ChaveDestruidaException(Guid dekId) : CryptographicException($"A chave {dekId} não existe mais: o dado é irrecuperável.");

public sealed record InfoDaDek(Guid Id, int VersaoKek, bool Ativa, DateTimeOffset CriadaEm);

/// <summary>
/// Guarda as DEKs de cada tenant, sempre embrulhadas pela KEK. A DEK em claro só existe na memória,
/// durante a operação. Cada tenant tem uma DEK ativa para cifrar e quantas antigas forem precisas para decifrar.
/// </summary>
public sealed class Chaveiro(Banco banco, ProvedorDeKek kms, TimeProvider relogio)
{
    public sealed record DekAberta(Guid Id, byte[] Chave);

    /// <summary>DEK ativa do tenant. Cria a primeira (e a versão 1 da KEK) na primeira vez.</summary>
    public async Task<DekAberta> AtivaAsync(string tenant, CancellationToken ct = default)
    {
        await using var c = await banco.AbrirAsync(ct);
        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "select id, versao_kek, dek_embrulhada from deks where tenant = $t and ativa = 1";
            cmd.Parameters.AddWithValue("$t", tenant);
            await using var l = await cmd.ExecuteReaderAsync(ct);
            if (await l.ReadAsync(ct))
            {
                var id = Guid.Parse(l.GetString(0));
                return new DekAberta(id, kms.Desembrulhar(tenant, l.GetInt32(1), (byte[])l[2]));
            }
        }

        return await RotacionarDekAsync(tenant, ct);
    }

    public async Task<byte[]> AbrirAsync(string tenant, Guid dekId, CancellationToken ct = default)
    {
        await using var c = await banco.AbrirAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "select versao_kek, dek_embrulhada from deks where tenant = $t and id = $id";
        cmd.Parameters.AddWithValue("$t", tenant);
        cmd.Parameters.AddWithValue("$id", dekId.ToString());
        await using var l = await cmd.ExecuteReaderAsync(ct);
        if (!await l.ReadAsync(ct))
        {
            throw new ChaveDestruidaException(dekId);
        }

        return kms.Desembrulhar(tenant, l.GetInt32(0), (byte[])l[1]);
    }

    /// <summary>Cria uma DEK nova e a torna ativa. As antigas continuam valendo para decifrar.</summary>
    public async Task<DekAberta> RotacionarDekAsync(string tenant, CancellationToken ct = default)
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        var id = Guid.CreateVersion7();

        await using var c = await banco.AbrirAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var versao = await VersaoKekAsync(c, tx, tenant, ct);

        await using (var desativa = c.CreateCommand())
        {
            desativa.Transaction = tx;
            desativa.CommandText = "update deks set ativa = 0 where tenant = $t";
            desativa.Parameters.AddWithValue("$t", tenant);
            await desativa.ExecuteNonQueryAsync(ct);
        }

        await using (var insere = c.CreateCommand())
        {
            insere.Transaction = tx;
            insere.CommandText = "insert into deks (id, tenant, versao_kek, dek_embrulhada, ativa, criada_em) values ($id, $t, $v, $dek, 1, $em)";
            insere.Parameters.AddWithValue("$id", id.ToString());
            insere.Parameters.AddWithValue("$t", tenant);
            insere.Parameters.AddWithValue("$v", versao);
            insere.Parameters.AddWithValue("$dek", kms.Embrulhar(tenant, versao, dek));
            insere.Parameters.AddWithValue("$em", relogio.GetUtcNow().ToString("O", CultureInfo.InvariantCulture));
            await insere.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return new DekAberta(id, dek);
    }

    /// <summary>
    /// Rotação da KEK: desembrulha cada DEK com a versão antiga e embrulha com a nova.
    /// Os dados não são tocados: por isso o envelope existe. Devolve quantas DEKs foram reembrulhadas.
    /// </summary>
    public async Task<int> RotacionarKekAsync(string tenant, CancellationToken ct = default)
    {
        await using var c = await banco.AbrirAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var nova = await VersaoKekAsync(c, tx, tenant, ct) + 1;

        var deks = new List<(string Id, int Versao, byte[] Embrulhada)>();
        await using (var le = c.CreateCommand())
        {
            le.Transaction = tx;
            le.CommandText = "select id, versao_kek, dek_embrulhada from deks where tenant = $t";
            le.Parameters.AddWithValue("$t", tenant);
            await using var l = await le.ExecuteReaderAsync(ct);
            while (await l.ReadAsync(ct))
            {
                deks.Add((l.GetString(0), l.GetInt32(1), (byte[])l[2]));
            }
        }

        foreach (var (id, versao, embrulhada) in deks)
        {
            var dek = kms.Desembrulhar(tenant, versao, embrulhada);
            await using var grava = c.CreateCommand();
            grava.Transaction = tx;
            grava.CommandText = "update deks set versao_kek = $v, dek_embrulhada = $dek where id = $id";
            grava.Parameters.AddWithValue("$v", nova);
            grava.Parameters.AddWithValue("$dek", kms.Embrulhar(tenant, nova, dek));
            grava.Parameters.AddWithValue("$id", id);
            await grava.ExecuteNonQueryAsync(ct);
            CryptographicOperations.ZeroMemory(dek);
        }

        await using (var versaoCmd = c.CreateCommand())
        {
            versaoCmd.Transaction = tx;
            versaoCmd.CommandText = "insert into kek_versoes (tenant, versao) values ($t, $v) on conflict (tenant) do update set versao = excluded.versao";
            versaoCmd.Parameters.AddWithValue("$t", tenant);
            versaoCmd.Parameters.AddWithValue("$v", nova);
            await versaoCmd.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return deks.Count;
    }

    /// <summary>Apagamento criptográfico: sem as DEKs, todo dado cifrado do tenant vira ruído, inclusive em backups do banco de dados.</summary>
    public async Task DestruirAsync(string tenant, CancellationToken ct = default)
    {
        await using var c = await banco.AbrirAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "delete from deks where tenant = $t";
        cmd.Parameters.AddWithValue("$t", tenant);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<InfoDaDek>> ListarAsync(string tenant, CancellationToken ct = default)
    {
        await using var c = await banco.AbrirAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "select id, versao_kek, ativa, criada_em from deks where tenant = $t order by criada_em";
        cmd.Parameters.AddWithValue("$t", tenant);
        await using var l = await cmd.ExecuteReaderAsync(ct);
        var lista = new List<InfoDaDek>();
        while (await l.ReadAsync(ct))
        {
            lista.Add(new InfoDaDek(Guid.Parse(l.GetString(0)), l.GetInt32(1), l.GetInt32(2) == 1, DateTimeOffset.Parse(l.GetString(3), CultureInfo.InvariantCulture)));
        }

        return lista;
    }

    private static async Task<int> VersaoKekAsync(SqliteConnection c, SqliteTransaction tx, string tenant, CancellationToken ct)
    {
        await using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "select versao from kek_versoes where tenant = $t";
        cmd.Parameters.AddWithValue("$t", tenant);
        return await cmd.ExecuteScalarAsync(ct) is long v ? (int)v : 1;
    }
}
