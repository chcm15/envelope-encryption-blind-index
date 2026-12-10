# ADR 0001: cifra em envelope com KEK e DEK por tenant

## Contexto

Dados pessoais de vários tenants ficam na mesma tabela. Queremos que um vazamento do banco não revele nada, que a chave mestra possa ser trocada sem recifrar todos os dados e que um tenant possa ser apagado de vez.

## Decisão

- Cada tenant tem DEKs (chaves de dados) aleatórias de 256 bits. Uma está ativa para cifrar; as antigas ficam para decifrar.
- As DEKs só são guardadas embrulhadas por uma KEK (chave de chave) do tenant, com AES-GCM.
- A KEK nunca sai do provedor de chaves. Aqui ele é simulado: deriva KEKs com HKDF de uma chave raiz da configuração, por tenant e versão. Em produção seria um serviço de chaves com HSM.
- Rotacionar a KEK reembrulha só as DEKs, que são poucas. Rotacionar a DEK cifra os dados novos com a chave nova e uma rotina recifra os antigos.
- Apagar as DEKs de um tenant é apagamento criptográfico: os dados viram ruído, inclusive nos backups.

## Consequências

- Rotação de KEK custa o número de DEKs, não o número de registros.
- Cada leitura desembrulha uma DEK. Em produção, com KMS remoto, seria preciso cache curto de DEKs em memória.
- Backup das DEKs embrulhadas passa a ser tão crítico quanto o dos dados.
