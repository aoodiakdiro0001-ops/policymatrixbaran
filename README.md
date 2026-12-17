# policymatrixbaran - find the permission hole before an agent does

**One trailing comma in `.claude/settings.json` silently disables every deny rule and hook. `worktree_remove` inherits `edit`, so an editing agent can delete its worktree with unsaved work. And a path rule written with `*` also matches `../`. This lints the configs, then fuzzes the path rules with an attack matrix.**

```bash
policymatrixbaran check --target opencode.json
policymatrixbaran lint-claude .claude/settings.json
policymatrixbaran fuzz --root . --pattern "src/**" --pattern "*.txt"
policymatrixbaran ci --target opencode.json --claude .claude/settings.json --fail-on-bypass
```

Python 3.8+ standard library only. It reads configs and resolves paths; it never runs an agent or a shell command.

## The problem it solves

An agent's permission file is code. A syntax error is not a harmless warning: the client ignores the whole file, so the deny list and the hooks disappear together. A path pattern that looks anchored is not, because `*` crosses `/`. And a destructive tool can be reachable through a permission meant for something else. This tool makes those three failure modes visible before they matter.

## What you get

- **`lint-claude`** - strict JSON (a trailing comma is `CRITICAL` with its line number and the reason), broad `allow` rules (`Bash(*)`), allow rules covering destructive commands (`rm`, `curl`, `chmod`, `git push`...), `defaultMode: bypassPermissions`, `enableAllProjectMcpServers`, and hooks defined while `disableAllHooks` is true.
- **`check`** - OpenCode config, JSONC comments allowed: `worktree_remove` not denied while `edit` is allowed, `bash` allowed for everything, unbounded `webfetch`/`write`, and MCP servers pinned to `@latest`.
- **`fuzz`** - resolves `..`, `.`, absolute paths, `~`, `.git/worktrees/...`, URL-encoded `%2e%2e`, the unicode `‥` and space-trailing tricks against your glob patterns with `realpath`, plus a symlink escape probe that creates and removes its own link. A rule that allows a path resolving outside the root is reported.
- **`ci`** - everything at once with one exit code (`--fail-on-bypass`).
- **`--json`** on every command.

## Proof from this build

**17/17 unit tests pass** (`pytest tests -q`): JSONC stripping that keeps `http://` strings, valid JSON, trailing comma -> `PM-01` CRITICAL at the right line, an unreadable file, broad and dangerous allow rules, bypass mode and project MCP servers, the hooks conflict, the `worktree_remove` gap and its fixed form, bash/`@latest`, JSONC acceptance, wildcard vs narrow path patterns, `src/*` matching `../` (the documented bypass class), the symlink probe cleaning up after itself, and the CLI exit codes plus the aggregated `ci`.

## Requirements

Python 3.8+. Nothing else.

## Honest scope

- It is a static scanner: it reads config and resolves paths, it does not exercise the agent.
- The path matrix is a documented set of tricks, not every OS quirk (Windows ADS and case folding are not simulated).
- The OpenCode and Claude schemas move: rules are keyed to the fields named in this README, and unknown fields are ignored rather than guessed.
- A clean report means "none of these rules fired", not "the configuration is safe".

---

# العربية - policymatrixbaran

**فاصلة زائدة واحدة في `.claude/settings.json` تُعطّل كل قواعد المنع والخطافات بصمت. و`worktree_remove` يرث صلاحية `edit` فيستطيع وكيل يعدّل الملفات حذف شجرة عمله مع العمل غير المحفوظ. وقاعدة مسار مكتوبة بـ`*` تطابق `../` أيضاً. هذه الأداة تدقّق الإعدادات ثم تختبر قواعد المسارات بمصفوفة هجومية.**

- **`lint-claude`**: JSON صارم (الفاصلة الزائدة = `CRITICAL` مع رقم السطر والسبب)، قواعد `allow` واسعة أو تغطي أوامر مدمّرة، `bypassPermissions`، `enableAllProjectMcpServers`، وتعارض `hooks` مع `disableAllHooks`.
- **`check`**: إعداد OpenCode مع السماح بتعليقات JSONC: `worktree_remove` غير محظور مع `edit` مسموح، `bash` مفتوح، وMCP مثبت على `@latest`.
- **`fuzz`**: يحل `..` و`.` والمسارات المطلقة و`~` و`.git/worktrees/` و`%2e%2e` و`‥` والمسافة اللاحقة مقابل أنماطك بـ`realpath`، مع فحص رابط رمزي يُنشأ ويُحذف تلقائياً.
- **`ci`**: كل شيء مرة واحدة مع رمز خروج واحد.
- **17/17 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · لا يشغّل وكيلاً ولا أمر شل.
- **النطاق بصدق:** فحص ساكن يقرأ الإعدادات ويحل المسارات فقط؛ والمصفوفة مجموعة موثقة من الحيل وليست كل خصوصيات أنظمة التشغيل؛ وتقرير نظيف يعني «لم تُطلق قاعدة» لا «الإعداد آمن».

---

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.
