using System.Text;
using EnvelopeEncryption.Chaves;
using EnvelopeEncryption.Clientes;
using EnvelopeEncryption.Cripto;

namespace EnvelopeEncryption.Tests;

public sealed class ClientesTests
{
    [Fact]
    public async Task Busca_por_cpf_e_email_acha_o_cliente_e_devolve_em_claro()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var novo = Sinteticos.Cliente(10);
        var id = await amb.Clientes.CadastrarAsync("tenant-a", novo);
        await amb.Clientes.CadastrarAsync("tenant-a", Sinteticos.Cliente(11));

        var porCpf = Assert.Single(await amb.Clientes.BuscarPorCpfAsync("tenant-a", Sinteticos.Formatado(novo.Cpf)));
        var porEmail = Assert.Single(await amb.Clientes.BuscarPorEmailAsync("tenant-a", novo.Email.ToUpperInvariant()));

        Assert.Equal(id, porCpf.Id);
        Assert.Equal(id, porEmail.Id);
        Assert.Equal(novo.Cpf, porCpf.Cpf);
        Assert.Equal(novo.Nome, porCpf.Nome);
    }

    [Fact]
    public async Task Outro_tenant_nao_acha_o_mesmo_cpf()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var novo = Sinteticos.Cliente(20);
        await amb.Clientes.CadastrarAsync("tenant-a", novo);

        Assert.Empty(await amb.Clientes.BuscarPorCpfAsync("tenant-b", novo.Cpf));
    }

    [Fact]
    public async Task Mesmo_cpf_pode_existir_em_tenants_diferentes_mas_nao_duas_vezes_no_mesmo()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var novo = Sinteticos.Cliente(30);
        await amb.Clientes.CadastrarAsync("tenant-a", novo);
        await amb.Clientes.CadastrarAsync("tenant-b", novo);

        await Assert.ThrowsAsync<CpfDuplicadoException>(() => amb.Clientes.CadastrarAsync("tenant-a", novo with { Email = "outra@example.com" }));
    }

    [Fact]
    public async Task Arquivo_do_banco_nao_contem_nenhum_dado_pessoal_em_claro()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var novos = Enumerable.Range(40, 5).Select(Sinteticos.Cliente).ToList();
        foreach (var n in novos)
        {
            await amb.Clientes.CadastrarAsync("tenant-a", n);
        }

        var bytes = Encoding.UTF8.GetString(await File.ReadAllBytesAsync(amb.Arquivo));
        foreach (var n in novos)
        {
            Assert.DoesNotContain(n.Cpf, bytes);
            Assert.DoesNotContain(n.Email, bytes);
            Assert.DoesNotContain(n.Nome, bytes);
        }
    }

    [Fact]
    public async Task Rotacao_da_kek_reembrulha_as_deks_sem_tocar_nos_dados()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var novo = Sinteticos.Cliente(50);
        var id = await amb.Clientes.CadastrarAsync("tenant-a", novo);
        var antes = await LerAsync(amb, "select cpf from clientes where id = $p", id.ToString());
        var dekAntes = await LerAsync(amb, "select dek_embrulhada from deks where tenant = $p", "tenant-a");

        Assert.Equal(1, await amb.Chaveiro.RotacionarKekAsync("tenant-a"));

        Assert.Equal(antes, await LerAsync(amb, "select cpf from clientes where id = $p", id.ToString()));
        Assert.NotEqual(dekAntes, await LerAsync(amb, "select dek_embrulhada from deks where tenant = $p", "tenant-a"));
        Assert.Equal(2, Assert.Single(await amb.Chaveiro.ListarAsync("tenant-a")).VersaoKek);
        Assert.Equal(novo.Cpf, (await amb.Clientes.ObterAsync("tenant-a", id))!.Cpf);
    }

    [Fact]
    public async Task Rotacao_da_dek_cifra_novos_com_a_nova_e_recifra_os_antigos()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var antigo = await amb.Clientes.CadastrarAsync("tenant-a", Sinteticos.Cliente(60));
        var primeira = (await amb.Chaveiro.AtivaAsync("tenant-a")).Id;

        var segunda = (await amb.Chaveiro.RotacionarDekAsync("tenant-a")).Id;
        var novo = await amb.Clientes.CadastrarAsync("tenant-a", Sinteticos.Cliente(61));

        Assert.Equal(primeira, CifraDeCampo.IdDaChave(await LerAsync(amb, "select cpf from clientes where id = $p", antigo.ToString())));
        Assert.Equal(segunda, CifraDeCampo.IdDaChave(await LerAsync(amb, "select cpf from clientes where id = $p", novo.ToString())));
        Assert.Equal(Sinteticos.Cpf(60), (await amb.Clientes.ObterAsync("tenant-a", antigo))!.Cpf);

        Assert.Equal(1, await amb.Clientes.RecifrarAsync("tenant-a"));
        Assert.Equal(segunda, CifraDeCampo.IdDaChave(await LerAsync(amb, "select cpf from clientes where id = $p", antigo.ToString())));
        Assert.Equal(Sinteticos.Cpf(60), (await amb.Clientes.ObterAsync("tenant-a", antigo))!.Cpf);
        Assert.Equal(0, await amb.Clientes.RecifrarAsync("tenant-a"));
    }

    [Fact]
    public async Task Apagamento_criptografico_torna_os_dados_irrecuperaveis_so_naquele_tenant()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var esquecido = await amb.Clientes.CadastrarAsync("tenant-a", Sinteticos.Cliente(70));
        var mantido = await amb.Clientes.CadastrarAsync("tenant-b", Sinteticos.Cliente(71));

        await amb.Clientes.EsquecerTenantAsync("tenant-a");

        await Assert.ThrowsAsync<ChaveDestruidaException>(() => amb.Clientes.ObterAsync("tenant-a", esquecido));
        Assert.Empty(await amb.Clientes.BuscarPorCpfAsync("tenant-a", Sinteticos.Cpf(70)));
        Assert.Equal(Sinteticos.Cpf(71), (await amb.Clientes.ObterAsync("tenant-b", mantido))!.Cpf);
    }

    [Fact]
    public async Task Cifrado_copiado_de_outro_registro_nao_decifra()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var vitima = await amb.Clientes.CadastrarAsync("tenant-a", Sinteticos.Cliente(80));
        var atacante = await amb.Clientes.CadastrarAsync("tenant-a", Sinteticos.Cliente(81));

        // Quem tem acesso ao banco copia o CPF de um cliente para o registro de outro.
        await using (var c = await amb.Banco.AbrirAsync())
        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "update clientes set cpf = (select cpf from clientes where id = $v) where id = $a";
            cmd.Parameters.AddWithValue("$v", vitima.ToString());
            cmd.Parameters.AddWithValue("$a", atacante.ToString());
            await cmd.ExecuteNonQueryAsync();
        }

        await Assert.ThrowsAsync<FalhaDeDecifragemException>(() => amb.Clientes.ObterAsync("tenant-a", atacante));
    }

    [Fact]
    public async Task Dek_guardada_nunca_e_a_dek_em_claro()
    {
        await using var amb = await new Sinteticos.Ambiente().IniciarAsync();
        var dek = await amb.Chaveiro.AtivaAsync("tenant-a");

        var guardada = await LerAsync(amb, "select dek_embrulhada from deks where id = $p", dek.Id.ToString());

        Assert.NotEqual(dek.Chave, guardada);
        Assert.Equal(-1, guardada.AsSpan().IndexOf(dek.Chave.AsSpan(0, 8)));
    }

    private static async Task<byte[]> LerAsync(Sinteticos.Ambiente amb, string sql, string parametro)
    {
        await using var c = await amb.Banco.AbrirAsync();
        await using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$p", parametro);
        return (byte[])(await cmd.ExecuteScalarAsync())!;
    }
}
