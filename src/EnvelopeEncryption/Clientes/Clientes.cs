using System.Security.Cryptography;
using System.Text;
using EnvelopeEncryption.Chaves;
using EnvelopeEncryption.Cripto;
using EnvelopeEncryption.Indice;
using Microsoft.Data.Sqlite;

namespace EnvelopeEncryption.Clientes;

public sealed record NovoCliente(string Nome, string Cpf, string Email);

public sealed record Cliente(Guid Id, string Nome, string Cpf, string Email);

public sealed class CpfDuplicadoException() : Exception("Já existe cliente com este CPF neste tenant.");

/// <summary>
/// Cadastro de clientes com nome, CPF e e-mail cifrados por campo, e índices cegos para buscar por CPF e e-mail.
/// O banco nunca vê o valor em claro: nem na coluna, nem no índice, nem no parâmetro da consulta.
/// </summary>
public sealed class Clientes(Banco banco, Chaveiro chaveiro, ProvedorDeKek kms)
{
    public async Task<Guid> CadastrarAsync(string tenant, NovoCliente novo, CancellationToken ct = default)
    {
        var cpf = Normalizacao.Cpf(novo.Cpf);
        var email = Normalizacao.Email(novo.Email);
        if (string.IsNullOrWhiteSpace(novo.Nome) || novo.Nome.Length > 200)
        {
            throw new ValorInvalidoException("Nome obrigatório, com até 200 caracteres.");
        }

        var id = Guid.CreateVersion7();
        var dek = await chaveiro.AtivaAsync(tenant, ct);
        try
        {
            await using var c = await banco.AbrirAsync(ct);
            await using var cmd = c.CreateCommand();
            cmd.CommandText =
                """
                insert into clientes (id, tenant, nome, cpf, email, cpf_indice, email_indice, dek_id)
                values ($id, $t, $nome, $cpf, $email, $icpf, $iemail, $dek)
                """;
            cmd.Parameters.AddWithValue("$id", id.ToString());
            cmd.Parameters.AddWithValue("$t", tenant);
            cmd.Parameters.AddWithValue("$nome", Cifrar(dek, tenant, id, "nome", novo.Nome.Trim()));
            cmd.Parameters.AddWithValue("$cpf", Cifrar(dek, tenant, id, "cpf", cpf));
            cmd.Parameters.AddWithValue("$email", Cifrar(dek, tenant, id, "email", email));
            cmd.Parameters.AddWithValue("$icpf", IndiceCego.Calcular(kms.ChaveDeIndice(tenant, "cpf"), cpf));
            cmd.Parameters.AddWithValue("$iemail", IndiceCego.Calcular(kms.ChaveDeIndice(tenant, "email"), email));
            cmd.Parameters.AddWithValue("$dek", dek.Id.ToString());
            await cmd.ExecuteNonQueryAsync(ct);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
        {
            throw new CpfDuplicadoException();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek.Chave);
        }

        return id;
    }

    public Task<IReadOnlyList<Cliente>> BuscarPorCpfAsync(string tenant, string cpf, CancellationToken ct = default) =>
        BuscarAsync(tenant, "cpf_indice", IndiceCego.Calcular(kms.ChaveDeIndice(tenant, "cpf"), Normalizacao.Cpf(cpf)), ct);

    public Task<IReadOnlyList<Cliente>> BuscarPorEmailAsync(string tenant, string email, CancellationToken ct = default) =>
        BuscarAsync(tenant, "email_indice", IndiceCego.Calcular(kms.ChaveDeIndice(tenant, "email"), Normalizacao.Email(email)), ct);

    public async Task<Cliente?> ObterAsync(string tenant, Guid id, CancellationToken ct = default)
    {
        var lista = await LerAsync(tenant, "id = $valor", id.ToString(), ct);
        return lista.Count == 0 ? null : lista[0];
    }

    /// <summary>Recifra com a DEK ativa os registros que ainda usam DEKs antigas. Devolve quantos mudaram.</summary>
    public async Task<int> RecifrarAsync(string tenant, CancellationToken ct = default)
    {
        var ativa = await chaveiro.AtivaAsync(tenant, ct);
        try
        {
            var antigos = new List<(Guid Id, byte[] Nome, byte[] Cpf, byte[] Email)>();
            await using var c = await banco.AbrirAsync(ct);
            await using (var le = c.CreateCommand())
            {
                le.CommandText = "select id, nome, cpf, email from clientes where tenant = $t and dek_id <> $dek";
                le.Parameters.AddWithValue("$t", tenant);
                le.Parameters.AddWithValue("$dek", ativa.Id.ToString());
                await using var l = await le.ExecuteReaderAsync(ct);
                while (await l.ReadAsync(ct))
                {
                    antigos.Add((Guid.Parse(l.GetString(0)), (byte[])l[1], (byte[])l[2], (byte[])l[3]));
                }
            }

            foreach (var r in antigos)
            {
                var cliente = await DecifrarAsync(tenant, r.Id, r.Nome, r.Cpf, r.Email, ct);
                await using var grava = c.CreateCommand();
                grava.CommandText = "update clientes set nome = $nome, cpf = $cpf, email = $email, dek_id = $dek where id = $id";
                grava.Parameters.AddWithValue("$nome", Cifrar(ativa, tenant, r.Id, "nome", cliente.Nome));
                grava.Parameters.AddWithValue("$cpf", Cifrar(ativa, tenant, r.Id, "cpf", cliente.Cpf));
                grava.Parameters.AddWithValue("$email", Cifrar(ativa, tenant, r.Id, "email", cliente.Email));
                grava.Parameters.AddWithValue("$dek", ativa.Id.ToString());
                grava.Parameters.AddWithValue("$id", r.Id.ToString());
                await grava.ExecuteNonQueryAsync(ct);
            }

            return antigos.Count;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ativa.Chave);
        }
    }

    /// <summary>Junto com a destruição das chaves, apaga os índices: o HMAC deixa de servir para confirmar um CPF conhecido.</summary>
    public async Task EsquecerTenantAsync(string tenant, CancellationToken ct = default)
    {
        await chaveiro.DestruirAsync(tenant, ct);
        await using var c = await banco.AbrirAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "update clientes set cpf_indice = null, email_indice = null where tenant = $t";
        cmd.Parameters.AddWithValue("$t", tenant);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private async Task<IReadOnlyList<Cliente>> BuscarAsync(string tenant, string coluna, string indice, CancellationToken ct) =>
        await LerAsync(tenant, $"{coluna} = $valor", indice, ct);

    private async Task<IReadOnlyList<Cliente>> LerAsync(string tenant, string filtro, string valor, CancellationToken ct)
    {
        var linhas = new List<(Guid Id, byte[] Nome, byte[] Cpf, byte[] Email)>();
        await using (var c = await banco.AbrirAsync(ct))
        await using (var cmd = c.CreateCommand())
        {
            // O filtro vem só de constantes desta classe; o valor vai sempre por parâmetro.
            cmd.CommandText = $"select id, nome, cpf, email from clientes where tenant = $t and {filtro}";
            cmd.Parameters.AddWithValue("$t", tenant);
            cmd.Parameters.AddWithValue("$valor", valor);
            await using var l = await cmd.ExecuteReaderAsync(ct);
            while (await l.ReadAsync(ct))
            {
                linhas.Add((Guid.Parse(l.GetString(0)), (byte[])l[1], (byte[])l[2], (byte[])l[3]));
            }
        }

        var clientes = new List<Cliente>();
        foreach (var r in linhas)
        {
            clientes.Add(await DecifrarAsync(tenant, r.Id, r.Nome, r.Cpf, r.Email, ct));
        }

        return clientes;
    }

    private async Task<Cliente> DecifrarAsync(string tenant, Guid id, byte[] nome, byte[] cpf, byte[] email, CancellationToken ct)
    {
        var dek = await chaveiro.AbrirAsync(tenant, CifraDeCampo.IdDaChave(nome), ct);
        try
        {
            return new Cliente(id, Decifrar(dek, tenant, id, "nome", nome), Decifrar(dek, tenant, id, "cpf", cpf), Decifrar(dek, tenant, id, "email", email));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public static byte[] Contexto(string tenant, Guid id, string campo) => Encoding.UTF8.GetBytes($"{tenant}|clientes|{campo}|{id}");

    private static byte[] Cifrar(Chaveiro.DekAberta dek, string tenant, Guid id, string campo, string valor) =>
        CifraDeCampo.Cifrar(dek.Chave, dek.Id, Encoding.UTF8.GetBytes(valor), Contexto(tenant, id, campo));

    private static string Decifrar(byte[] dek, string tenant, Guid id, string campo, byte[] cifrado) =>
        Encoding.UTF8.GetString(CifraDeCampo.Decifrar(dek, cifrado, Contexto(tenant, id, campo)));
}
