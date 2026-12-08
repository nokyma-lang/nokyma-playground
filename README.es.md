<p align="right"><a href="README.md">English</a> | <strong>Español</strong></p>

<p align="center"><img src="assets/logo.jpeg" alt="Nokyma — The LLM-Native Language" width="180" /></p>

# Nokyma Web Playground (`nokyma-playground`)

Servidor HTTP/1.1 sin dependencias externas e interfaz web interactiva embebida en 8 idiomas para [**Nokyma (`nokyma-lang/nokyma`)**](https://github.com/nokyma-lang/nokyma).

## Funcionalidades

- **Cero Dependencias Externas**: Rust puro (`std::net`) con recursos HTML/CSS/JS embebidos (`en`, `es`, `fr`, `de`, `pt`, `it`, `ja`, `zh`).
- **4 Pestañas Interactivas**:
  1. **PetShop Live**: proxy en vivo hacia la API CQRS PetShop (`GET /admin/stats`, cotización multi-divisa `/quote`, CRUD, vaciado de Outbox, demo `401`, inspector HTTP).
  2. **Scenario Runner**: 11 escenarios E2E automatizados verificando rollback Perceus, proyección Outbox y errores localizados.
  3. **Language Lab**: `Check`, `Run`, `Inspect`, `Disasm`, `Emit C11` y `Native AOT vs VM` con códigos `NKxxxx` clicables (`nokymac explain`).
  4. **i18n Studio**: explorador interactivo de `Money` ISO 4217, locales CLDR, zonas horarias IANA con DST y diagnósticos en 8 idiomas.
- **Ejecución en Sandbox**: límite de 5s de reloj, entorno limpio, tope de 64 KiB de código y 256 KiB de salida, y auditoría previa de capacidades (`HTTP 403 capability_denied` si se solicita cualquier capacidad distinta de `ClockCap`).

## Inicio Rápido

```bash
# Ejecutar en local (requiere `nokymac` en PATH o NOKYMAC_BIN)
NOKYMAC_BIN=/ruta/a/nokymac PLAYGROUND_BIND=127.0.0.1:8090 cargo run --release

# O construir la imagen Docker independiente (descarga nokymac v1.1.0 con verificación SHA-256)
docker build -t nokyma-playground .
docker run -p 8090:8090 nokyma-playground
```

## Repositorios Relacionados

- [**`nokyma-lang/nokyma`**](https://github.com/nokyma-lang/nokyma) — Compilador core (`nokymac`), 12 crates en el workspace, servidor MCP y GitHub Releases.
- [**`nokyma-lang/nokyma-examples`**](https://github.com/nokyma-lang/nokyma-examples) — Aplicaciones escaparate completas (PetShop CQRS + PostgreSQL + MongoDB + Playground).

## Licencia

Licencia dual **MIT OR Apache-2.0**.
