# Журнал находок безопасности

Проект: `k-yu-yuzhakov-edu-mtuci-ru/practices` (Java 21, Spring Boot 3.5.4).
Статусы: новая, подтверждена, ложное срабатывание, исправлена, принятый риск.

## Лабораторная работа 2 — секреты и SAST

Инструменты: Gitleaks **8.30.1** (`zricethezav/gitleaks:v8.30.1`), Semgrep CE **1.190.0**
(`semgrep/semgrep:1.190.0`). Набор правил Semgrep зафиксирован в репозитории:
`.semgrep/java.yml` (снимок официального набора `p/java`, 60 правил, получен 2026-12-25)
и `.semgrep/project.yml` (правила под стек приложения: dom4j SAXReader, RestTemplate).
Порог блокировки: семантика Semgrep `ERROR` = High/Critical (блокирует), `WARNING` = Medium,
`INFO` = Low. Любая находка Gitleaks блокирует сборку.

### Автоматические находки

| ID               | Правило / CWE                                                | Место                                                  | Уровень и источник                         | Воспроизведение                                                                                                     | Решение                                                                                                                      | Коммит    | Статус                            |
| ---------------- | ------------------------------------------------------------ | ------------------------------------------------------ | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | --------- | --------------------------------- |
| L2-01            | `mtuci.java.xxe.saxreader`, CWE-611                          | `XmlController.java:16`                                | ERROR, Semgrep 1.190.0                     | `POST /api/xml/parse` с `<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/hosts">]>` возвращает содержимое файла    | `SAXReader.setFeature("...disallow-doctype-decl", true)`, отключены внешние general/parameter entities; ошибка разбора → 400 | `602d81a` | исправлена                        |
| L2-02            | `mtuci.java.ssrf.resttemplate`, CWE-918                      | `ProxyController.java:13`                              | ERROR, Semgrep 1.190.0                     | `GET /api/proxy?targetUrl=http://127.0.0.1:<port>/...` обращается к локальному адресу                               | `UrlSafety.requirePublicHttpsUrl`: только `https`, проверка всех resolved-адресов на loopback/private/link-local и т.п.      | `602d81a` | исправлена                        |
| L2-03            | `mtuci.java.ssrf.resttemplate`, CWE-918                      | `CourseController.java:80`                             | ERROR, Semgrep 1.190.0                     | `GET /api/courses/import?url=http://127.0.0.1:<port>/...` обращается к локальному адресу                            | та же проверка `UrlSafety.requirePublicHttpsUrl`                                                                             | `602d81a` | исправлена                        |
| L2-04            | `java.spring.security.audit.spring-sqli.spring-sqli`, CWE-89 | `CourseService.java:42`                                | WARNING, Semgrep 1.190.0                   | `GET /api/courses/search?title=O'Reilly` ломает конкатенированный SQL                                               | параметризованный запрос `WHERE title = ?` (`jdbc.query(sql, rm, title)`)                                                    | `602d81a` | исправлена                        |
| L2-05 (контроль) | `mtuci-training-secret`, CWE-798 (учебное правило)           | `training/secret.txt` в ветке `test/02-control-secret` | Gitleaks 8.30.1, HIGH-порог «любой секрет» | синтетический неработающий токен `MTUCI_SECRET_...`; после удаления строки новым коммитом маркер остаётся в истории | ветка не сливается; в рабочей ветке секрета нет                                                                              | —         | подтверждена (контрольный пример) |

Результаты до/после (локальные отчёты: `practices/evidence/lab2/`):

- Semgrep до исправления (`semgrep-before.json`): 4 находки (3 ERROR + 1 WARNING) в
  `CourseController.java`, `ProxyController.java`, `XmlController.java`, `CourseService.java`.
- Semgrep после (`semgrep-after.json`): 0 находок, гейт `SAST errors: 0 blocking: 0` (exit 0).
- Gitleaks на рабочей ветке (`gitleaks-dir.json`, `gitleaks-clean-history.json`): 0 находок;
  дерево и история `HEAD` проверены с `--redact`, `GIT_DEPTH=0`.
- Контрольный секрет: шаг 1 — `mtuci-training-secret` найден в дереве и истории (exit 1);
  шаг 2 (строка удалена) — дерево чистое, история всё ещё содержит находку в коммите
  `e1f2d7dc` (exit 1). Отчёты `control-secret-step{1,2}-*.json`; значения замаскированы
  (`"REDACTED"`).
- Контрольный дефект SAST (`test/02-control-sast`, коммит `d2c529d7`): гейт вернул
  `SAST errors: 0 blocking: 1` (exit 1) по правилу `mtuci.java.xxe.saxreader`
  (`XmlController.java:16`), отчёт `control-sast-semgrep.json`.

### Ручная проверка участков

1. **Обработка внешних данных.** Проверены `XmlController` (XML из тела запроса),
   `ProxyController` и `CourseController` (URL из query), `CourseService` (поиск по title),
   `application.yaml`. Выводы совпали с SAST: XXE, SSRF в двух эндпоинтах и SQL-инъекция
   подтверждены и исправлены (L2-01–L2-04), регрессионные тесты — `SecurityRegressionTests`
   (коммит `763892f`). Дополнительно вручную подтверждены (без исправления в этой работе):
   `management.endpoints.web.exposure.include: "*"`, H2-консоль с `web-allow-others: true`,
   `server.error.include-stacktrace: ALWAYS`, CORS `allowedOrigins("*")` и
   `@CrossOrigin("*")` — статус **подтверждена**, рекомендации в разделе ниже.
2. **Аутентификация и доступ к данным.** Проверены `AuthController`, `UserService`,
   `data.sql`, `UserRepository`: пароли хранятся и сравниваются в открытом виде; успешный вход
   логирует пароль (`log.info("... with password {}", password)`); `POST /register` принимает
   роль из запроса (возможность создать `TEACHER`); `UserService` не хэширует пароль.
   Статус **подтверждена** (проблемы не входят в минимальный объём исправлений lab 2,
   зафиксированы для следующих работ). Требуемые меры: BCrypt/Argon2, запрет роли из запроса,
   удаление логирования секретов, отказ от открытых демо-паролей.

### Принятые ограничения и рекомендации

- Gitleaks ищет по дереву (`gitleaks dir`) и по истории текущей ветки (`gitleaks git
--log-opts=HEAD`); в pipeline включён `GIT_DEPTH: "0"` (полная история вместо глубины 20
  по умолчанию). Контрольные ветки `test/02-control-secret` и `test/02-control-sast` в `main`
  не сливаются и в сдаваемую ветку не входят.
- Исключения правил не применялись; порог SAST — `ERROR` (High/Critical), техническая ошибка
  (ненулевой код Semgrep, отсутствующий отчёт, непустой `errors`) блокирует job.
- Открытые подтверждённые находки (аутентификация/пароли, Actuator, H2-консоль, stacktrace,
  CORS, загрузка плагина по URL в `PluginLoader`) остаются в журнале и подлежат исправлению
  в последующих работах; общий `nosemgrep`/отключение категорий не использовались.
