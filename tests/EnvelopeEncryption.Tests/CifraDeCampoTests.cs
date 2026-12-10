using System.Security.Cryptography;
using System.Text;
using EnvelopeEncryption.Chaves;
using EnvelopeEncryption.Cripto;

namespace EnvelopeEncryption.Tests;

public sealed class CifraDeCampoTests
{
    private static readonly byte[] Contexto = Encoding.UTF8.GetBytes("tenant-a|clientes|cpf|1");
    private readonly byte[] _dek = RandomNumberGenerator.GetBytes(32);
    private readonly Guid _dekId = Guid.CreateVersion7();

    private byte[] Cifrar(string texto) => CifraDeCampo.Cifrar(_dek, _dekId, Encoding.UTF8.GetBytes(texto), Contexto);

    [Fact]
    public void Ida_e_volta_preserva_o_valor_e_carrega_o_id_da_chave()
    {
        var cifrado = Cifrar("ação, maçã e pão");

        Assert.Equal(_dekId, CifraDeCampo.IdDaChave(cifrado));
        Assert.Equal("ação, maçã e pão", Encoding.UTF8.GetString(CifraDeCampo.Decifrar(_dek, cifrado, Contexto)));
    }

    [Fact]
    public void Mesmo_valor_cifrado_duas_vezes_gera_textos_diferentes() =>
        Assert.NotEqual(Cifrar("12345678909"), Cifrar("12345678909"));

    [Fact]
    public void Qualquer_byte_alterado_e_detectado()
    {
        var cifrado = Cifrar("12345678909");
        for (var i = 17; i < cifrado.Length; i++)
        {
            var copia = (byte[])cifrado.Clone();
            copia[i] ^= 0x01;
            Assert.Throws<FalhaDeDecifragemException>(() => CifraDeCampo.Decifrar(_dek, copia, Contexto));
        }
    }

    [Theory]
    [InlineData("tenant-b|clientes|cpf|1")]
    [InlineData("tenant-a|clientes|email|1")]
    [InlineData("tenant-a|clientes|cpf|2")]
    public void Texto_cifrado_movido_para_outro_contexto_nao_decifra(string outro)
    {
        var cifrado = Cifrar("12345678909");

        Assert.Throws<FalhaDeDecifragemException>(() => CifraDeCampo.Decifrar(_dek, cifrado, Encoding.UTF8.GetBytes(outro)));
    }

    [Fact]
    public void Chave_errada_nao_decifra() =>
        Assert.Throws<FalhaDeDecifragemException>(() => CifraDeCampo.Decifrar(RandomNumberGenerator.GetBytes(32), Cifrar("x"), Contexto));

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 9, 1, 2, 3 })]
    public void Formato_desconhecido_e_rejeitado(byte[] lixo) =>
        Assert.Throws<FalhaDeDecifragemException>(() => CifraDeCampo.IdDaChave(lixo));

    [Fact]
    public void Dek_embrulhada_pela_kek_so_abre_no_mesmo_tenant_e_versao()
    {
        var kms = new ProvedorDeKek(RandomNumberGenerator.GetBytes(32));
        var embrulhada = kms.Embrulhar("tenant-a", 1, _dek);

        Assert.Equal(_dek, kms.Desembrulhar("tenant-a", 1, embrulhada));
        Assert.ThrowsAny<CryptographicException>(() => kms.Desembrulhar("tenant-b", 1, embrulhada));
        Assert.ThrowsAny<CryptographicException>(() => kms.Desembrulhar("tenant-a", 2, embrulhada));
    }

    [Fact]
    public void Raiz_curta_e_recusada() =>
        Assert.Throws<ArgumentException>(() => new ProvedorDeKek(new byte[16]));
}
