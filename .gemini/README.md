# Antigravity в Financial-AI-Agent

Конфигурация рассчитана на Antigravity App (`hub-2.36.0` / v2.36.0) и совместима с общей структурой обнаружения Antigravity (`.agents/` + `~/.gemini/config/`). Настройки Codex ([`.codex/`](../.codex/config.toml)) и Cursor ([`.cursor/`](../.cursor/README.md)) сохранены без изменений.

## Точки входа в проекте

| Компонент | Путь | Как загружается в Antigravity |
| --- | --- | --- |
| Правила проекта | [`AGENTS.md`](../AGENTS.md) | Автоматически как постоянное правило рабочей области (`always_on`). |
| Проектные навыки | [`.agents/skills/*/SKILL.md`](../.agents/skills) | Автоматически (15 навыков в одном источнике без дублирования). |
| Манифест субагентов | [`.agents/agents.json`](../.agents/agents.json) | Подключает каталог `.gemini/agents` к стандартному обнаружению. |
| Профили субагентов | [`.gemini/agents/*.md`](agents) | 11 ролей в Markdown с YAML frontmatter, согласованных с `.codex/agents` и `.cursor/agents`. |

## Глобальные настройки машины (вне репозитория)

В репозитории хранятся только общие проектные правила и роли. Личные глобальные настройки располагаются в `~/.gemini/config/`:

- `~/.gemini/config/AGENTS.md` — постоянные правила общения (русский язык, обращение на «ты»), проверки фактов и архитектуры (источник: `AI-Workspace/instructions/codex-instructions.md`). Проектный `AGENTS.md` и проектные навыки имеют приоритет в этом репозитории.
- `~/.gemini/config/skills/{code-style,tech-stack,test-writer}/SKILL.md` — персональные навыки разработки из `AI-Workspace/skills/code-skills`.
- `~/.gemini/config/plugins/github-mcp/` — локальный плагин для удалённого GitHub MCP (`https://api.githubcopilot.com/mcp/`, `X-MCP-Toolsets: repos,issues,pull_requests`) со вводом токена через штатные `variables` без хранения секрета в открытом конфиге. Для `gh` CLI и `git` также доступен встроенный навык `permissioned-github`.
- Плагин Cloudflare (`antigravity-plugins-partners/plugin/cloudflare`) ставится из Antigravity Marketplace со штатной OAuth-авторизацией в браузере (токены в `~/.gemini/antigravity/mcp_oauth_tokens.json`).

## Команды и маршрутизация

Сохранена иерархия из [AGENTS.md](../AGENTS.md) и [docs/development/agents.md](../docs/development/agents.md):

- **Разработка:** `основной агент → dev-lead → {backend-developer, desktop-developer, platform-developer, enclave-developer}`.
- **QA:** `основной агент → qa-lead → {code-reviewer, bank-auditor, security-auditor, deploy-auditor, test-author}`.

### Вложенная делегация и резервный маршрут

Antigravity App v2.36.0 поддерживает вложенную делегацию через `invoke_subagent` (глубина вложенности до 10 уровней по документации). В профилях `dev-lead` и `qa-lead` инструмент `invoke_subagent` включён явно, а у исполнителей, рецензента, аудиторов и `test-author` — исключён.

Если в конкретной сессии или режиме вложенный вызов `invoke_subagent` недоступен, лид возвращает основному агенту план делегирования (роли, границы записи или область проверки, критерии, diff/пути), основной агент вызывает нужные роли и возвращает результаты лиду для сводки.

## Границы прав и ограничения только инструкцией

| Роли | Технические ограничения (`tools` / `commandExecutionPolicy`) | Ограничения только инструкцией роли |
| --- | --- | --- |
| `code-reviewer`, `bank-auditor`, `security-auditor`, `deploy-auditor` | `tools: [read_file, manage_task, search_web, send_message]`. Отсутствуют `edit_file`, `write_file`, `run_command` и `invoke_subagent` (режим чтения обеспечен технически; `manage_task` платформа добавляет автоматически). | Не имеют инструмента поиска/листинга файлов, поэтому для полного охвата запрашивают точный список путей, `diff` и вывод проверок у `qa-lead` или основного агента. |
| `qa-lead` | `tools: [read_file, run_command, manage_task, search_web, invoke_subagent, send_message, manage_subagents]`, `commandExecutionPolicy: sandbox`. Отключены `edit_file` и `write_file`. | Запрет на изменение рабочего дерева через `run_command` и требование запускать кэширующие команды в изолированной среде при аудите без записи заданы только инструкцией роли. |
| `backend-developer`, `desktop-developer`, `platform-developer`, `enclave-developer` | Полный набор инструментов разработки (`read_file`, `edit_file`, `write_file`, `run_command`, `manage_task`, `search_web`, `send_message`), `commandExecutionPolicy: sandbox`, без `invoke_subagent`. | Границы каталогов и запрет трогать чужие/смежные файлы задаются инструкцией роли и распределением владельцев от `dev-lead`. |
| `test-author` | Те же инструменты разработки и `commandExecutionPolicy: sandbox`, без `invoke_subagent`. | Ограничение записи только назначенными файлами в `tests/` задаётся только инструкцией роли и заданием `qa-lead`. |
| `dev-lead` | Инструменты разработки + `invoke_subagent`, `manage_subagents`; `commandExecutionPolicy: sandbox`. | Не подменять независимый QA; интеграционные правки фиксировать за собой без пересечения с исполнителями. |

## Как проверить настройку

1. Открой корень `Financial-AI-Agent` как активный проект в Antigravity App (**Settings > Projects > Financial AI Agent > Customizations**).
2. Убедись, что отображаются:
   - **Rules:** `user_global` и проектный `AGENTS.md`.
   - **Skills:** 15 проектных навыков из `.agents/skills` и глобальные `code-style`, `tech-stack`, `test-writer`.
   - **Custom Agents:** все 11 ролей (`dev-lead`, `backend-developer`, `desktop-developer`, `platform-developer`, `enclave-developer`, `qa-lead`, `code-reviewer`, `bank-auditor`, `security-auditor`, `deploy-auditor`, `test-author`).
   - **Plugins / MCP:** `GitHub MCP` (и `Cloudflare` после установки из Marketplace) в **Customizations > Installed**.
3. Проведи два пробных вызова без записи в код:
   - «Попроси `dev-lead` через `backend-developer` в режиме только чтения проверить контракт в `tests/infra/test_requirements_alignment.py` и `docs/architecture/src.md`».
   - «Попроси `qa-lead` через `code-reviewer` в режиме только чтения проверить `.agents/agents.json` и `.gemini/agents/code-reviewer.md`».
