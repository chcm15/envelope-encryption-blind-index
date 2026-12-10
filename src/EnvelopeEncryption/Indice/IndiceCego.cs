using System.Security.Cryptography;
using System.Text;

namespace EnvelopeEncryption.Indice;

/// <summary>
/// Índice cego: HMAC-SHA256 do valor normalizado com uma chave por tenant e por campo.
/// Permite busca exata sem decifrar a tabela. Sem a chave, o índice não serve para testar CPFs um a um,
/// o que um SHA-256 puro permitiria (só existem 10^9 CPFs possíveis).
/// </summary>
public static class IndiceCego
{
    public static string Calcular(byte[] chave, string valorNormalizado) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(chave, Encoding.UTF8.GetBytes(valorNormalizado)));
}
