using System.Security.Cryptography;
using EnvelopeEncryption.Chaves;
using EnvelopeEncryption.Clientes;

namespace EnvelopeEncryption.Tests;

/// <summary>Dados sintéticos: CPFs gerados com dígito válido a partir de uma semente e e-mails em example.com.</summary>
internal static class Sinteticos
{
    public static string Cpf(int semente)
    {
        var d = new int[11];
        var base9 = (100_000_000 + semente * 7919) % 1_000_000_000;
        for (var i = 8; i >= 0; i--)
        {
            d[i] = base9 % 10;
            base9 /= 10;
        }

        d[9] = Digito(d, 9);
        d[10] = Digito(d, 10);
        return string.Concat(d);

        static int Digito(int[] d, int tamanho)
        {
            var soma = 0;
            for (var i = 0; i < tamanho; i++)
            {
                soma += d[i] * (tamanho + 1 - i);
            }

            var resto = soma % 11;
            return resto < 2 ? 0 : 11 - resto;
        }
    }

    public static string Formatado(string cpf) => $"{cpf[..3]}.{cpf[3..6]}.{cpf[6..9]}-{cpf[9..]}";

    public static NovoCliente Cliente(int semente) => new($"Pessoa Teste {semente}", Cpf(semente), $"pessoa{semente}@example.com");

    /// <summary>Monta as peças sem HTTP, com SQLite em arquivo temporário e raiz aleatória.</summary>
    public sealed class Ambiente : IAsyncDisposable
    {
        private readonly string _pasta = Directory.CreateTempSubdirectory("envelope-tests-").FullName;

        public Ambiente()
        {
            Arquivo = Path.Combine(_pasta, "dados.db");
            Banco = new Banco($"Data Source={Arquivo};Pooling=False");
            Kms = new ProvedorDeKek(RandomNumberGenerator.GetBytes(32));
            Chaveiro = new Chaveiro(Banco, Kms, TimeProvider.System);
            Clientes = new Clientes.Clientes(Banco, Chaveiro, Kms);
        }

        public string Arquivo { get; }

        public Banco Banco { get; }

        public ProvedorDeKek Kms { get; }

        public Chaveiro Chaveiro { get; }

        public Clientes.Clientes Clientes { get; }

        public async Task<Ambiente> IniciarAsync()
        {
            await Banco.CriarEsquemaAsync();
            return this;
        }

        public ValueTask DisposeAsync()
        {
            try
            {
                Directory.Delete(_pasta, recursive: true);
            }
            catch (IOException)
            {
            }

            return ValueTask.CompletedTask;
        }
    }
}
