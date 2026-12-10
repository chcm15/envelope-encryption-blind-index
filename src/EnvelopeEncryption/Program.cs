using EnvelopeEncryption.Chaves;
using EnvelopeEncryption.Clientes;
using EnvelopeEncryption.Cripto;
using EnvelopeEncryption.Indice;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(sp => new Banco(sp.GetRequiredService<IConfiguration>().GetConnectionString("Dados") ?? "Data Source=dados.db"));
builder.Services.AddSingleton(sp =>
{
    // Chave raiz do "KMS" simulado. Sem ela a API não sobe: nunca existe um valor padrão.
    var raiz = sp.GetRequiredService<IConfiguration>()["Chaves:Raiz"];
    if (string.IsNullOrWhiteSpace(raiz))
    {
        throw new InvalidOperationException("Defina Chaves__Raiz com 32 bytes em base64 (veja o README).");
    }

    return new ProvedorDeKek(Convert.FromBase64String(raiz));
});
builder.Services.AddSingleton<Chaveiro>();
builder.Services.AddSingleton<Clientes>();

var app = builder.Build();

app.Services.GetRequiredService<ProvedorDeKek>();
await app.Services.GetRequiredService<Banco>().CriarEsquemaAsync();

app.MapOpenApi();

var tenants = app.MapGroup("/tenants/{tenant}");

tenants.MapPost("/clientes", async (string tenant, NovoCliente novo, Clientes clientes, CancellationToken ct) =>
{
    try
    {
        var id = await clientes.CadastrarAsync(tenant, novo, ct);
        return Results.Created($"/tenants/{tenant}/clientes/{id}", new { id });
    }
    catch (ValorInvalidoException ex)
    {
        return Results.Problem(ex.Message, statusCode: StatusCodes.Status400BadRequest);
    }
    catch (CpfDuplicadoException ex)
    {
        return Results.Problem(ex.Message, statusCode: StatusCodes.Status409Conflict);
    }
});

tenants.MapGet("/clientes/{id:guid}", async (string tenant, Guid id, Clientes clientes, CancellationToken ct) =>
{
    try
    {
        return await clientes.ObterAsync(tenant, id, ct) is { } cliente ? Results.Ok(cliente) : Results.NotFound();
    }
    catch (ChaveDestruidaException)
    {
        return Results.Problem("As chaves deste tenant foram destruídas; o dado é irrecuperável.", statusCode: StatusCodes.Status410Gone);
    }
});

// Busca por POST: CPF e e-mail não vão para a URL, que acaba em log de proxy e histórico.
tenants.MapPost("/clientes/busca", async (string tenant, Busca busca, Clientes clientes, CancellationToken ct) =>
{
    try
    {
        var achados = busca switch
        {
            { Cpf: { Length: > 0 } cpf } => await clientes.BuscarPorCpfAsync(tenant, cpf, ct),
            { Email: { Length: > 0 } email } => await clientes.BuscarPorEmailAsync(tenant, email, ct),
            _ => throw new ValorInvalidoException("Informe cpf ou email."),
        };
        return Results.Ok(achados);
    }
    catch (ValorInvalidoException ex)
    {
        return Results.Problem(ex.Message, statusCode: StatusCodes.Status400BadRequest);
    }
});

tenants.MapGet("/chaves", async (string tenant, Chaveiro chaveiro, CancellationToken ct) => Results.Ok(await chaveiro.ListarAsync(tenant, ct)));

tenants.MapPost("/chaves/rotacionar-dek", async (string tenant, Chaveiro chaveiro, Clientes clientes, CancellationToken ct) =>
{
    var nova = await chaveiro.RotacionarDekAsync(tenant, ct);
    var recifrados = await clientes.RecifrarAsync(tenant, ct);
    return Results.Ok(new { dekAtiva = nova.Id, recifrados });
});

tenants.MapPost("/chaves/rotacionar-kek", async (string tenant, Chaveiro chaveiro, CancellationToken ct) =>
    Results.Ok(new { reembrulhadas = await chaveiro.RotacionarKekAsync(tenant, ct) }));

tenants.MapDelete("/chaves", async (string tenant, Clientes clientes, CancellationToken ct) =>
{
    await clientes.EsquecerTenantAsync(tenant, ct);
    return Results.NoContent();
});

app.Run();

internal sealed record Busca(string? Cpf, string? Email);

public partial class Program;
