using Microsoft.Data.Sqlite;

namespace EnvelopeEncryption.Chaves;

/// <summary>SQLite do estudo. Em produção, chaves e dados ficariam em bancos separados, com acessos separados.</summary>
public sealed class Banco(string conexao)
{
    public async Task<SqliteConnection> AbrirAsync(CancellationToken ct = default)
    {
        var c = new SqliteConnection(conexao);
        await c.OpenAsync(ct);
        return c;
    }

    public async Task CriarEsquemaAsync(CancellationToken ct = default)
    {
        await using var c = await AbrirAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText =
            """
            pragma journal_mode = wal;
            create table if not exists kek_versoes (
                tenant      text primary key,
                versao      integer not null
            );
            create table if not exists deks (
                id              text primary key,
                tenant          text    not null,
                versao_kek      integer not null,
                dek_embrulhada  blob    not null,
                ativa           integer not null,
                criada_em       text    not null
            );
            create index if not exists ix_deks_tenant on deks (tenant, ativa);
            create table if not exists clientes (
                id              text primary key,
                tenant          text not null,
                nome            blob not null,
                cpf             blob not null,
                email           blob not null,
                cpf_indice      text null,
                email_indice    text null,
                dek_id          text not null
            );
            create unique index if not exists ux_clientes_cpf on clientes (tenant, cpf_indice);
            create index if not exists ix_clientes_email on clientes (tenant, email_indice);
            """;
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
