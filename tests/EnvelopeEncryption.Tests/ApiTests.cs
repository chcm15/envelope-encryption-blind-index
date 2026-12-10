using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace EnvelopeEncryption.Tests;

public sealed class ApiTests : IDisposable
{
    private readonly string _pasta = Directory.CreateTempSubdirectory("envelope-api-").FullName;
    private readonly WebApplicationFactory<Program> _app;
    private readonly HttpClient _http;

    public ApiTests()
    {
        _app = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Dados"] = $"Data Source={Path.Combine(_pasta, "dados.db")};Pooling=False",
            ["Chaves:Raiz"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        })));
        _http = _app.CreateClient();
    }

    public void Dispose()
    {
        _http.Dispose();
        _app.Dispose();
    }

    [Fact]
    public async Task Cadastra_busca_por_post_e_esquece_o_tenant()
    {
        var novo = Sinteticos.Cliente(90);
        var criado = await _http.PostAsJsonAsync("/tenants/tenant-a/clientes", novo);
        Assert.Equal(HttpStatusCode.Created, criado.StatusCode);

        var busca = await _http.PostAsJsonAsync("/tenants/tenant-a/clientes/busca", new { cpf = Sinteticos.Formatado(novo.Cpf) });
        var achados = await busca.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(novo.Email, achados[0].GetProperty("email").GetString());

        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("/tenants/tenant-a/clientes", novo)).StatusCode);

        var rotacao = await _http.PostAsync("/tenants/tenant-a/chaves/rotacionar-dek", null);
        Assert.Equal(1, (await rotacao.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("recifrados").GetInt32());

        Assert.Equal(HttpStatusCode.NoContent, (await _http.DeleteAsync("/tenants/tenant-a/chaves")).StatusCode);
        Assert.Equal(HttpStatusCode.Gone, (await _http.GetAsync(criado.Headers.Location)).StatusCode);
    }

    [Theory]
    [InlineData("Pessoa", "123", "p@example.com")]
    [InlineData("Pessoa", null, "sem-arroba")]
    [InlineData("", null, "p@example.com")]
    public async Task Entrada_invalida_e_400(string nome, string? cpf, string email)
    {
        var resposta = await _http.PostAsJsonAsync("/tenants/tenant-a/clientes", new { nome, cpf = cpf ?? Sinteticos.Cpf(5), email });

        Assert.Equal(HttpStatusCode.BadRequest, resposta.StatusCode);
    }

    [Fact]
    public void Sem_chave_raiz_a_api_nao_sobe()
    {
        using var semRaiz = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, c) =>
            c.AddInMemoryCollection(new Dictionary<string, string?> { ["Chaves:Raiz"] = "" })));

        var erro = Assert.ThrowsAny<Exception>(() => semRaiz.CreateClient());
        Assert.Contains("Chaves__Raiz", erro.ToString());
    }
}
