# Context Map — unio-protocol

Mapa determinístico enxuto (~2,5-3 KB) para eliminar releituras por subagentes.
- Pastas: `connectors`, `core`, `docs`, `hub`, `node`, `spec`, `target`

## 1. Módulos e Endpoints HTTP
- nenhum

## 2. Autorização, Papéis e Segurança
- Políticas/Papéis: nenhum
- Flags/Middleware: nenhum

## 3. Banco, Locks e Transações
- Primitivas: nenhum
- SQLite/SQL embutido: nenhum | Ferramentas LLM: nenhum

## 4. Migrações e Matriz ACL
- Contagem: 0 `.up.sql` / 0 `.down.sql` | Última: `nenhuma`
- ACL: grant_runtime.sql=não, verify_runtime.sql=não | Objetos: nenhum

## 5. Fixtures e Helpers de Teste
- Parciais: nenhum | Helpers: nenhum

## 6. Configuração e Quirks de Ambiente
- Env keys: nenhum
- Base paths: nenhum | Arquivos-chave: `.brain.yaml`, `lefthook.yml`
- Quirks: Windows usar `npm.cmd`; Docker Linux usar `--add-host host.docker.internal:host-gateway`.
