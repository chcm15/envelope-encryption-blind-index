using System.Security.Cryptography;
using System.Text;

namespace EnvelopeEncryption.Chaves;

/// <summary>
/// Faz o papel de um serviço de gerenciamento de chaves (KMS): guarda as chaves mestras e só expõe
/// "embrulhar" e "desembrulhar". Aqui as KEKs são derivadas com HKDF de uma chave raiz da configuração,
/// uma por tenant e por versão. Num ambiente real a raiz ficaria num HSM e este código viraria chamadas de rede.
/// </summary>
public sealed class ProvedorDeKek
{
    private readonly byte[] _raiz;

    public ProvedorDeKek(byte[] raiz)
    {
        if (raiz.Length < 32)
        {
            throw new ArgumentException("A chave raiz precisa de ao menos 32 bytes.", nameof(raiz));
        }

        _raiz = raiz;
    }

    public byte[] Embrulhar(string tenant, int versaoKek, byte[] dek)
    {
        var kek = Kek(tenant, versaoKek);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var saida = new byte[12 + dek.Length + 16];
            nonce.CopyTo(saida, 0);
            using var aes = new AesGcm(kek, 16);
            aes.Encrypt(nonce, dek, saida.AsSpan(12, dek.Length), saida.AsSpan(12 + dek.Length), Contexto(tenant, versaoKek));
            return saida;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public byte[] Desembrulhar(string tenant, int versaoKek, byte[] embrulhada)
    {
        var kek = Kek(tenant, versaoKek);
        try
        {
            var dek = new byte[embrulhada.Length - 12 - 16];
            using var aes = new AesGcm(kek, 16);
            aes.Decrypt(embrulhada.AsSpan(0, 12), embrulhada.AsSpan(12, dek.Length), embrulhada.AsSpan(12 + dek.Length), dek, Contexto(tenant, versaoKek));
            return dek;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Chave do índice cego. Separada da KEK e da DEK: quem tem uma não deduz a outra.</summary>
    public byte[] ChaveDeIndice(string tenant, string campo) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, _raiz, 32, info: Encoding.UTF8.GetBytes($"indice-cego|{tenant}|{campo}"));

    private byte[] Kek(string tenant, int versao) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, _raiz, 32, info: Encoding.UTF8.GetBytes($"kek|{tenant}|v{versao}"));

    private static byte[] Contexto(string tenant, int versao) => Encoding.UTF8.GetBytes($"dek|{tenant}|v{versao}");
}
