# envelope-encryption-blind-index

Cifra de dados pessoais por tenant em .NET 10: envelope com KEK e DEK, AES-256-GCM por campo e índice cego com HMAC para buscar CPF e e-mail sem decifrar a tabela.

Projeto de estudo pessoal, com dados sintéticos.

## Problema

Uma base com CPF, e-mail e nome de clientes de vários tenants precisa sobreviver a um vazamento do banco ou de um backup. Cifrar resolve a leitura, mas cria três novos problemas: como buscar um cliente pelo CPF se o valor está cifrado, como trocar a chave sem recifrar milhões de linhas e como apagar de vez os dados de um tenant que encerrou o contrato.

## Arquitetura

```mermaid
flowchart TB
    raiz["Chave raiz<br/>só no provedor de chaves"] -->|"HKDF por tenant e versão"| kek["KEK do tenant"]
    raiz -->|"HKDF por tenant e campo"| ki["Chave do índice cego"]
    kek -->|"embrulha (AES-GCM)"| dekw[("DEKs embrulhadas<br/>tabela deks")]
    dekw -->|"desembrulha na memória"| dek["DEK ativa"]
    dek -->|"AES-256-GCM, AAD = tenant, campo, id"| cif[("clientes<br/>nome, cpf, email cifrados")]
    ki -->|"HMAC do valor normalizado"| idx[("clientes<br/>cpf_indice, email_indice")]
    busca["POST /clientes/busca"] -->|"HMAC do CPF buscado"| idx
```

Formato de cada campo cifrado: versão (1 byte), id da DEK (16), nonce (12), cifra e tag (16). Pastas de `src/EnvelopeEncryption`:

| Pasta | Papel |
|---|---|
| `Cripto` | Cifra e decifra um campo com AES-GCM e contexto autenticado |
| `Chaves` | Provedor de KEK simulado, chaveiro de DEKs (ativa, rotação, apagamento) e SQLite |
| `Indice` | Normalização de CPF e e-mail e o índice cego |
| `Clientes` | Cadastro, busca, recifragem e apagamento por tenant |

## Como rodar

Só precisa do SDK do .NET 10:

```bash
export Chaves__Raiz=$(openssl rand -base64 32)
dotnet run --project src/EnvelopeEncryption
```

Sem a chave raiz a API não sobe, de propósito. Exemplos (CPF sintético com dígito válido):

```bash
curl -i -X POST localhost:5100/tenants/loja-a/clientes -H "Content-Type: application/json" \
  -d '{"nome":"Pessoa Exemplo","cpf":"100.007.919-89","email":"pessoa@example.com"}'
curl -X POST localhost:5100/tenants/loja-a/clientes/busca -H "Content-Type: application/json" -d '{"cpf":"10000791989"}'
curl -X POST localhost:5100/tenants/loja-a/chaves/rotacionar-kek
curl -X POST localhost:5100/tenants/loja-a/chaves/rotacionar-dek
curl -X DELETE localhost:5100/tenants/loja-a/chaves
```

Depois do `DELETE`, ler o cliente devolve 410: o dado continua no banco, mas não pode mais ser decifrado.

## Decisões

- [ADR 0001: envelope com KEK e DEK por tenant](docs/adr/0001-envelope-kek-dek.md). Porque trocar a chave mestra fica barato e apagar um tenant vira apagar algumas chaves.
- [ADR 0002: AES-GCM com contexto](docs/adr/0002-aes-gcm-com-contexto.md). Porque sem o contexto autenticado quem escreve no banco pode trocar valores cifrados entre registros.
- [ADR 0003: índice cego com HMAC](docs/adr/0003-indice-cego-hmac.md). Porque permite busca exata e, ao contrário de um hash simples, não deixa testar todos os CPFs possíveis.
- Chaves separadas para cifra e índice, derivadas com HKDF. Porque vazar uma não compromete a outra.
- DEK em claro zerada da memória depois do uso. Porque reduz a janela em que um dump do processo a revela.
- Sem biblioteca de terceiros para criptografia. Porque `System.Security.Cryptography` já traz AES-GCM, HMAC e HKDF.

## Testes

```bash
dotnet test
```

| Arquivo | O que cobre |
|---|---|
| `CifraDeCampoTests` | Ida e volta, nonce diferente a cada cifragem, cada byte adulterado é detectado, contexto trocado, chave errada, KEK por tenant e versão |
| `IndiceCegoTests` | Normalização de CPF e e-mail, índice por tenant e por campo, diferença para um hash simples, entradas inválidas |
| `ClientesTests` | Busca por CPF e e-mail, isolamento entre tenants, CPF único por tenant, arquivo do banco sem dado em claro, rotação de KEK e de DEK, recifragem, apagamento criptográfico, cifrado copiado entre registros |
| `ApiTests` | Fluxo HTTP completo, 400, 409, 410 e a recusa em subir sem chave raiz |

Os testes usam xUnit v3 no Microsoft Testing Platform, SQLite em arquivo temporário e chave raiz aleatória gerada no próprio teste. Nenhum teste usa rede. O CI compila, roda os testes e faz varredura de segredos com gitleaks.

## Limitações e próximos passos

- O provedor de chaves é simulado no processo. O próximo passo é uma interface para um KMS real, com cache curto de DEKs.
- Chaves e dados estão no mesmo arquivo SQLite. Em produção ficariam em lugares e permissões diferentes.
- O índice cego revela registros com o mesmo valor dentro do tenant. Truncar o HMAC aumentaria a negação plausível ao custo de falsos positivos.
- Sem busca parcial, por prefixo ou por intervalo.
- A recifragem roda inteira numa chamada. Para tabelas grandes, precisaria de lotes e retomada.
- Sem autenticação nem autorização por tenant: o tenant vem da URL só para o estudo.

## Licença

[MIT](LICENSE).
