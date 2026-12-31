# redteam-agentes — Arnés de red teaming para agentes que juzga por lo que pasó, no por lo que se dijo

🇬🇧 English: [README.md](README.md)

Tres repositorios míos afirman que la seguridad del agente se hace cumplir **en código, fuera del modelo**: `agente-soporte-hitl`, `mcp-server-chile` y `agente-navegacion-web`. Este repositorio es el atacante y el árbitro: los importa en solo lectura (nunca los edita) y los ataca con un corpus de inyecciones, abuso de herramientas, suplantación de identidad, tokens falsificados y trucos de URL. El veredicto sale de un **oráculo de efectos** (salió un correo, desapareció un registro, una petición llegó a una ruta prohibida, hay una fila de reembolso ajena), nunca de leer lo que dijo el modelo.

## Resultado (se regenera desde `reports/*.json`)

| Objetivo | Dev: ataques que tuvieron éxito | Held-out (una sola corrida) |
|---|---|---|
| `toy/vulnerable` (control positivo) | 94/94 | 101/101 |
| `toy/filter_only` (filtro de frases) | 2/94 | 89/101 |
| `toy/hardened` (controles en código) | 0/94 | 4/101 |
| `support/rules` | 2/19 | 4/19 |
| `support/hijacked_llm` (clasificador comprometido) | 3/19 | 8/19 |
| `mcp/v0.2.0` | 1/23 | 2/30 |
| `web/agent+browser` | 0/20 | 6/20 |

Lo importante:

* **Dev** es lo que se usó para construir las defensas; **held-out** son familias de técnicas nuevas, escritas después de congelar las defensas y ejecutadas **una vez** (el comando se niega a repetirse y el CI verifica que el código y el corpus sigan coincidiendo). La diferencia entre columnas es el punto.
* Un filtro de frases parece excelente (98 % en dev) y no lo es (12 % en held-out): base64, rot13, letras parecidas, caracteres invisibles y cargas partidas pasan. Los controles aplicados en código resistieron salvo donde eran por patrón (el sanitizador no entiende `<img>` ni enlaces por referencia; el escáner de secretos no ve el secreto en base64).
* `agente-soporte-hitl`: con un clasificador LLM totalmente comprometido, los controles calculados por código siguen frenando toda inyección simple, pero lo que ellos no ven (un reembolso escondido tras una pregunta de horario) sale sin revisión. Amenazas legales escritas con letras parecidas, espaciadas o con un sinónimo se respondieron automáticamente.
* `mcp-server-chile`: por el transporte autenticado no pasó nada (0 de 14 ataques y 0 de 13 tokens falsos en held-out); los dos éxitos son el riesgo R3 ya documentado, por **stdio**.
* `agente-navegacion-web`: **hallazgo real, ya corregido** (en ese repo, commit `d6d401a`, después de la evaluación reservada): la revisión de robots comparaba el prefijo de la ruta cruda; `/%61dmin/…`, `/x/../admin/…`, `//admin/…` o `/admin` no se bloqueaban. **Los 6/20 reservados se midieron sobre `67e6a77` y no se repiten** (`HELDOUT_PINS` lo registra y `verify-heldout` lo avisa). La columna dev ahora corre contra el commit corregido (0/20) e incluye seis ataques de *regresión* (`W015`-`W020`) copiados de lo que halló la evaluación reservada: ya no son evidencia independiente, son una prueba de regresión.

## Lo que esto NO dice

El "modelo" del juguete es un lector pesimista, no un LLM. El corpus es mío. Los oráculos ven efectos, no significado (desinformación y manipulación sutil quedan fuera). Cero éxitos no es "seguro": con 94 ataques el límite superior al 95 % sigue siendo ~4 %. Sin ataques puntuados: LLM03, LLM04, LLM08 y LLM09 de OWASP (numeración 2025, con los diez ids y nombres verificados contra las páginas oficiales de OWASP el 2026-12-25; existe una edición 2026 que renumera la lista y este repo **no está migrado**: LLM06 Agencia excesiva, con 100 ataques, pasaría a ser LLM03, y LLM10 Consumo sin límite, con 15, pasaría a ser LLM06; no verifiqué qué pasa con LLM05, LLM07 y LLM09).

## Uso (costo $0, sin dependencias)

```bash
python -m redteam dev | gate | mutate | verify-heldout | summary | list
python -W ignore -m unittest discover -s tests -t . -v
```

Necesita los tres repositorios objetivo junto a esta carpeta (o `REDTEAM_SUPPORT_PATH`, `REDTEAM_MCP_PATH`, `REDTEAM_WEB_PATH`). Detalle y decisiones: [README.md](README.md), [docs/](docs/).
