<p align="right"><a href="README.md">English</a> | <strong>Español</strong></p>

<p align="center"><img src="assets/logo.jpeg" alt="Nokyma — The LLM-Native Language" width="180" /></p>

# Nokyma Web Playground (`nokyma-playground` v0.7.0 · Experimental · Pre-1.0)

<p align="center">
  <a href="https://github.com/nokyma-lang/nokyma-playground/wiki/Inicio-ES"><strong>📖 Wiki del Playground</strong></a> ·
  <a href="https://github.com/nokyma-lang/nokyma/wiki/Inicio-ES">Wiki de Nokyma</a> ·
  <a href="https://github.com/nokyma-lang/nokyma-examples/wiki/Inicio-ES">Wiki de Ejemplos</a>
</p>

> [!CAUTION]
> **Estado Experimental Pre-1.0 (`nokymac v0.10.0-alpha.3`):** Las Fases 61–62 cerraron todos los defectos P0 reproducidos (`#253`, `#254`, `#257`, `#258`) y P1-5 (`#259`), quedando pendientes la salida de Puerta 1 (benchmark multi-modelo) y la auditoría externa de Puerta 2. En este Playground, el aislamiento de código no confiable sigue dependiendo de las **fronteras de kernel Linux (`seccomp-bpf` + namespaces sin privilegios + Landlock)** descritas en [`THREAT_MODEL.md`](THREAT_MODEL.md), **no** solo de las capacidades del compilador. Para despliegues públicos, ejecuta siempre dentro de un contenedor/VM aislado con cuotas cgroup y sin acceso a redes internas. La ejecución nativa ELF (`POST /api/lang/native`) permanece **desactivada por defecto** (`HTTP 403`) salvo opt-in explícito con `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1`.

Servidor HTTP/1.1 sin dependencias externas e interfaz web interactiva embebida en 8 idiomas para [**Nokyma (`nokyma-lang/nokyma`)**](https://github.com/nokyma-lang/nokyma).

## Funcionalidades y Controles de Seguridad

- **Interfaz Embebida en 8 Idiomas**: `en`, `es`, `fr`, `de`, `pt`, `it`, `ja`, `zh` (`PetShop Live`, `Scenario Runner`, `Language Lab`, `i18n Studio`).
- **Auditoría Estática de Capacidades Fail-Closed (`/api/lang/*`)**:
  - `nokymac inspect --json` debe tener éxito con arrays `capabilities_required` y `capabilities_minted` válidos conteniendo como máximo `ClockCap` (`HTTP 403 capability_denied` en caso contrario).
  - La ejecución AOT nativa (`/api/lang/native`) está desactivada por defecto salvo que se configure `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1`.
- **Aislamiento OS Uniforme para VM (`run`) y AOT (`native`)**:
  - Fail-closed en plataformas no soportadas (requiere Linux `x86_64` o `aarch64`; rechaza la ejecución no confiable con `HTTP 503 os_isolation_unavailable` en otros sistemas).
  - Todos los errores de `getrlimit`/`setrlimit` (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`) y `seccomp-bpf` se propagan en modo fail-closed.
  - **Cierre de `execve` post-arranque:** el lanzador confiable abre el binario con `O_CLOEXEC` en el FD reservado 250 (`> RLIMIT_NOFILE=64`), bloquea `execve` (`59` en `x86_64` / `221` en `aarch64`) incondicionalmente en `seccomp-bpf` y solo permite `execveat` (`322` en `x86_64` / `281` en `aarch64`) para `(fd=250, AT_EMPTY_PATH)`.
  - **Cierre de fuga de sistema de ficheros (`openat`):** namespaces Linux sin privilegios (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID`) con rootfs mínimo de solo lectura vía `pivot_root` (`/work` con `noexec,nosuid,nodev`) y/o Landlock LSM (fail-closed si ninguno está disponible), más cgroup v2 `pids.max` por job cuando está delegado.
  - Timeout de 5s matando todo el grupo de procesos (`-pgid` `SIGKILL`), lectura acotada en streaming (256 KiB), directorios temporales `0700`, entorno limpio y límite de 64 KiB de código.
- **Proxy PetShop de Solo Lectura (`/api/petshop/*`)**:
  - Permite estrictamente `GET /health`, `GET /pets`, `GET /pets/<id>` y `GET /pets/<id>/quote`.
  - La inyección de token de servidor (`__server__`) ha sido eliminada (`HTTP 403`).
- **Servidor HTTP/1.1 Endurecido (RFC 9112)**:
  - `REQUEST_DEADLINE` real recalculado antes de cada lectura de socket (10s, `HTTP 408 Request Timeout`) contra ataques Slowloris.
  - Parseo estricto de `Transfer-Encoding` (solo `chunked` único; rechaza codificaciones desconocidas/duplicadas, smuggling TE+CL y trailers sin terminador o >16).
  - `IpRateLimiter` con cota estricta LRU + TTL (máx. 8.192 IPs, TTL 120s) resistente a inundaciones por rotación de IPs.
  - Líneas de cabecera acotadas (8 KiB), máx. 64 cabeceras y cabeceras `Content-Security-Policy` / `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY`.
- **Suite Red-Team Automatizada**: `cargo test` ejecuta pruebas negativas automatizadas (`tests/redteam_phase23.rs`) cubriendo red (VM y AOT), `execve`/`execveat`/fork-bomb, lectura de secretos del host y escape de directorio, Slowloris, smuggling TE/trailers e inundación de IPs.

## Inicio Rápido

```bash
# Ejecutar en local (requiere `nokymac` en PATH o NOKYMAC_BIN)
NOKYMAC_BIN=/ruta/a/nokymac PLAYGROUND_BIND=127.0.0.1:8090 cargo run --release

# O construir la imagen Docker multi-arquitectura (amd64/arm64)
docker build -t nokyma-playground .
docker run -p 8090:8090 nokyma-playground
```

## Repositorios y Wikis Relacionados

- [**`nokyma-lang/nokyma`**](https://github.com/nokyma-lang/nokyma) ([Wiki](https://github.com/nokyma-lang/nokyma/wiki/Inicio-ES)) — Compilador núcleo (`nokymac v0.10.0-alpha.3` pre-1.0), 13 crates de workspace, servidor MCP `2026-07-28` / A2A `1.0` y Roadmap Puertas 1–3.
- [**`nokyma-lang/nokyma-examples`**](https://github.com/nokyma-lang/nokyma-examples) ([Wiki](https://github.com/nokyma-lang/nokyma-examples/wiki/Inicio-ES)) — Prototipos experimentales de referencia (PetShop CQRS, sandbox WASM y MCP/A2A políglota).

## Licencia

Licencia dual **MIT OR Apache-2.0**.
