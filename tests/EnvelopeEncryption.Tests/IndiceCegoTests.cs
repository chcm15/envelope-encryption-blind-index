using System.Security.Cryptography;
using System.Text;
using EnvelopeEncryption.Chaves;
using EnvelopeEncryption.Indice;

namespace EnvelopeEncryption.Tests;

public sealed class IndiceCegoTests
{
    private readonly ProvedorDeKek _kms = new(RandomNumberGenerator.GetBytes(32));

    [Fact]
    public void Cpf_com_e_sem_mascara_gera_o_mesmo_indice()
    {
        var cpf = Sinteticos.Cpf(1);
        var chave = _kms.ChaveDeIndice("tenant-a", "cpf");

        Assert.Equal(
            IndiceCego.Calcular(chave, Normalizacao.Cpf(cpf)),
            IndiceCego.Calcular(chave, Normalizacao.Cpf(Sinteticos.Formatado(cpf))));
    }

    [Fact]
    public void Email_ignora_caixa_e_espacos()
    {
        Assert.Equal("pessoa1@example.com", Normalizacao.Email("  Pessoa1@Example.COM "));
    }

    [Fact]
    public void Indice_muda_por_tenant_e_por_campo()
    {
        var valor = Normalizacao.Cpf(Sinteticos.Cpf(2));
        var a = IndiceCego.Calcular(_kms.ChaveDeIndice("tenant-a", "cpf"), valor);

        Assert.NotEqual(a, IndiceCego.Calcular(_kms.ChaveDeIndice("tenant-b", "cpf"), valor));
        Assert.NotEqual(a, IndiceCego.Calcular(_kms.ChaveDeIndice("tenant-a", "email"), valor));
    }

    [Fact]
    public void Indice_nao_e_um_hash_simples_que_daria_para_testar_por_forca_bruta()
    {
        var valor = Normalizacao.Cpf(Sinteticos.Cpf(3));
        var hashSimples = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(valor)));

        Assert.NotEqual(hashSimples, IndiceCego.Calcular(_kms.ChaveDeIndice("tenant-a", "cpf"), valor));
    }

    [Theory]
    [InlineData("123")]
    [InlineData("111.111.111-11")]
    [InlineData("123.456.789-00")]
    [InlineData("123456789O9")]
    [InlineData("123/456/789-09")]
    public void Cpf_invalido_e_rejeitado(string cpf) =>
        Assert.Throws<ValorInvalidoException>(() => Normalizacao.Cpf(cpf));

    [Theory]
    [InlineData("sem-arroba")]
    [InlineData("Nome <pessoa@example.com>")]
    [InlineData("")]
    public void Email_invalido_e_rejeitado(string email) =>
        Assert.Throws<ValorInvalidoException>(() => Normalizacao.Email(email));

    [Fact]
    public void Gerador_de_cpf_dos_testes_produz_cpfs_validos()
    {
        for (var i = 0; i < 200; i++)
        {
            Normalizacao.Cpf(Sinteticos.Cpf(i));
        }
    }
}
