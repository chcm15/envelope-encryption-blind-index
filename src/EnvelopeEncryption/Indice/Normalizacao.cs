using System.Net.Mail;

namespace EnvelopeEncryption.Indice;

public sealed class ValorInvalidoException(string mensagem) : Exception(mensagem);

/// <summary>
/// O índice cego só acha o que foi normalizado igual. "123.456.789-09" e "12345678909" precisam virar o mesmo texto
/// antes do HMAC, senão a busca exata falha sem aviso.
/// </summary>
public static class Normalizacao
{
    public static string Cpf(string valor)
    {
        var digitos = new string(valor.Where(char.IsAsciiDigit).ToArray());
        if (digitos.Length != 11 || valor.Any(c => !char.IsAsciiDigit(c) && c is not ('.' or '-' or ' ')))
        {
            throw new ValorInvalidoException("CPF precisa ter 11 dígitos.");
        }

        if (digitos.Distinct().Count() == 1 || !DigitosConferem(digitos))
        {
            throw new ValorInvalidoException("CPF com dígito verificador inválido.");
        }

        return digitos;
    }

    public static string Email(string valor)
    {
        var limpo = valor.Trim().ToLowerInvariant();
        if (limpo.Length > 254 || !MailAddress.TryCreate(limpo, out var endereco) || endereco.Address != limpo)
        {
            throw new ValorInvalidoException("E-mail inválido.");
        }

        return limpo;
    }

    private static bool DigitosConferem(string d)
    {
        int Digito(int tamanho)
        {
            var soma = 0;
            for (var i = 0; i < tamanho; i++)
            {
                soma += (d[i] - '0') * (tamanho + 1 - i);
            }

            var resto = soma % 11;
            return resto < 2 ? 0 : 11 - resto;
        }

        return Digito(9) == d[9] - '0' && Digito(10) == d[10] - '0';
    }
}
