using System.Security.Cryptography;

namespace EnvelopeEncryption.Cripto;

public sealed class FalhaDeDecifragemException(string mensagem, Exception? interna = null) : CryptographicException(mensagem, interna);

/// <summary>
/// AES-256-GCM por campo. Formato do texto cifrado:
/// versão (1 byte) | id da DEK (16) | nonce (12) | cifra (n) | tag (16).
/// O contexto (tenant, tabela, campo, registro) entra como dado associado (AAD): não é cifrado, mas é autenticado.
/// Copiar o CPF cifrado de um registro para outro, ou de um tenant para outro, faz a decifragem falhar.
/// </summary>
public static class CifraDeCampo
{
    public const byte Versao = 1;
    private const int TamanhoId = 16;
    private const int TamanhoNonce = 12;
    private const int TamanhoTag = 16;
    private const int Cabecalho = 1 + TamanhoId + TamanhoNonce;

    public static byte[] Cifrar(byte[] dek, Guid dekId, ReadOnlySpan<byte> textoClaro, ReadOnlySpan<byte> contexto)
    {
        var saida = new byte[Cabecalho + textoClaro.Length + TamanhoTag];
        saida[0] = Versao;
        dekId.TryWriteBytes(saida.AsSpan(1, TamanhoId));

        // Nonce aleatório de 96 bits por cifragem. Com uma DEK por tenant e rotação, o volume fica muito abaixo do limite seguro.
        var nonce = saida.AsSpan(1 + TamanhoId, TamanhoNonce);
        RandomNumberGenerator.Fill(nonce);

        using var aes = new AesGcm(dek, TamanhoTag);
        aes.Encrypt(nonce, textoClaro, saida.AsSpan(Cabecalho, textoClaro.Length), saida.AsSpan(Cabecalho + textoClaro.Length), contexto);
        return saida;
    }

    /// <summary>Lê o id da DEK sem decifrar, para saber qual chave buscar.</summary>
    public static Guid IdDaChave(ReadOnlySpan<byte> cifrado)
    {
        if (cifrado.Length < Cabecalho + TamanhoTag || cifrado[0] != Versao)
        {
            throw new FalhaDeDecifragemException("Texto cifrado em formato desconhecido.");
        }

        return new Guid(cifrado.Slice(1, TamanhoId));
    }

    public static byte[] Decifrar(byte[] dek, ReadOnlySpan<byte> cifrado, ReadOnlySpan<byte> contexto)
    {
        IdDaChave(cifrado);
        var tamanho = cifrado.Length - Cabecalho - TamanhoTag;
        var claro = new byte[tamanho];
        try
        {
            using var aes = new AesGcm(dek, TamanhoTag);
            aes.Decrypt(cifrado.Slice(1 + TamanhoId, TamanhoNonce), cifrado.Slice(Cabecalho, tamanho), cifrado[^TamanhoTag..], claro, contexto);
            return claro;
        }
        catch (AuthenticationTagMismatchException ex)
        {
            throw new FalhaDeDecifragemException("Texto cifrado adulterado ou contexto diferente do usado na cifragem.", ex);
        }
    }
}
