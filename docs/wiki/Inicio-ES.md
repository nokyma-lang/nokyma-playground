# Wiki de Nokyma Playground — Inicio en Español (`v0.7.0` · Pre-1.0)

> [!CAUTION]
> **Frontera de Seguridad:** Nokyma (`v0.10.0-beta.4`) es experimental pre-1.0 (las Fases 61–62 cerraron todos los P0 reproducidos y P1-5; siguen pendientes el benchmark de salida de Puerta 1 y la auditoría externa de Puerta 2). Este Playground aísla el código no confiable mediante **mecanismos del kernel Linux (`seccomp-bpf` + namespaces + Landlock)** descritos en [`THREAT_MODEL.md`](https://github.com/nokyma-lang/nokyma-playground/blob/main/THREAT_MODEL.md), nunca confiando únicamente en las capacidades del compilador.

## Páginas de esta Wiki
- [Home (EN)](Home)
- [Security & Threat Model](Security-and-Threat-Model) — Aislamiento OS, límites HTTP y suite red-team.
- [Deploy Local & Cloud Run](Deploy-Local-and-Cloud-Run) — Ejecución en local (`127.0.0.1`) y despliegue aislado.
- [WASM Host & Snippets](WASM-Host-and-Snippets) — Ejecutor WASM en navegador e inspector AST/Patch.

## Otros Recursos
- [README en Español](https://github.com/nokyma-lang/nokyma-playground/blob/main/README.es.md)
- [Wiki Principal de Nokyma (ES)](https://github.com/nokyma-lang/nokyma/wiki/Inicio-ES)
- [Wiki de Ejemplos (ES)](https://github.com/nokyma-lang/nokyma-examples/wiki/Inicio-ES)


## Enteros JSON · VM de v0.10.0-beta.4

Ejecuta [el ejemplo](https://github.com/nokyma-lang/nokyma-playground/blob/main/snippets/32_json_integers.nk) con `nokymac run snippets/32_json_integers.nk`. Debe mostrar el identificador `9007199254740993` como texto y `1000` céntimos a partir de `1e3`. Conserva los identificadores externos como texto. El compilador nativo de esta versión interpreta mal el exponente. Sigue la corrección en [core #289](https://github.com/nokyma-lang/nokyma/issues/289).
