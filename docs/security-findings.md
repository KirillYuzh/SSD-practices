# Журнал находок безопасности

Проект: `k-yu-yuzhakov-edu-mtuci-ru/practices` (Java 21, Spring Boot 3.5.16; в lab 2 было 3.5.4).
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

## Лабораторная работа 3 — SCA и SBOM

Инструменты: OWASP Dependency-Check Maven Plugin **13.1.0** (движок 13.1.0), CycloneDX Maven
Plugin **2.9.3**, CycloneDX CLI **0.33.1**, `jsonschema` 4.26.0. Порог блокировки SCA:
CVSSv3 >= **7.0** (`failBuildOnCVSS=7`), техническая ошибка (`failOnError=true`, отсутствующий
отчёт) блокирует задачу. Источник данных — NVD datafeed 2.0
(`https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{0}.json.gz`), локальный кэш
`.odc-data/`; на момент проверки `NVD Cache Last Modified` = `2026-12-25T14:00:07-05`
(`2026-12-25T19:00:07Z`). API-ключ NVD не использовался: без ключа NVD API вернул 429
(`../evidence/lab3/odc-run-nvdapi-no-key-429.log`), поэтому выбран datafeed.

Охват SCA: зависимость `compile`, `runtime`, `provided`; `skipTestScope=true` — тестовые
зависимости (26 компонентов) в SCA не входят. SBOM формируется с `includeTestScope=true`
и включает полное дерево (102 компонента после обновления; 103 до обновления).

Исходы проверок (локальные отчёты: `../evidence/lab3/`):

- **до обновления** (`dependency-check-report.json/.html`, `dependency-tree.txt`): SCA exit 1,
  74 записи с CVSSv3 >= 7.0 (60 уникальных CVE) в `dom4j:1.6.1`,
  `jackson-databind:2.19.2`, `log4j-api:2.24.3`, `spring-boot:3.5.4`, `spring-core:6.2.9`,
  `thymeleaf:3.1.3.RELEASE`, `tomcat-embed-core:10.1.43`;
- **после обновления без исключений** (`after/dependency-check-raw.json`, `after/odc-after-raw.log`):
  exit 1, 19 находок (12 уникальных HIGH/CRITICAL CVE в Spring Framework 6.2.19 —
  `spring-core`/`spring-tx`; 7 MEDIUM/LOW);
- **после обновления с адресными исключениями** (`after/dependency-check-report.json`,
  `after/odc-after-suppressed.log`): exit 0, 0 блокирующих, 7 MEDIUM/LOW;
- **технический отказ** (`odc-technical-failure.log`): пустой `dataDirectory`,
  `-DautoUpdate=false` → `NoDataException`, exit 1, отчёт не создан; конвейер трактует
  отсутствие отчёта как техническую ошибку и блокирует задачу;
- **контрольная ветка** `test/03-control-sca` (коммит `d3f490f`, не сливается): добавлена
  `org.apache.commons:commons-text:1.9` → ODC exit 1, `CVE-2022-42889` CRITICAL CVSSv3 9.8
  на `commons-text-1.9.jar` (`control-sca/dependency-check-report.json`, `control-sca/odc-control.log`).

### Находки SCA (до обновления, порог CVSSv3 >= 7.0)

Легенда путей: `starter-*` = `org.springframework.boot:spring-boot-starter-*`, `spring-*` =
`org.springframework:spring-*`, `tomcat-embed-*` = `org.apache.tomcat.embed:tomcat-embed-*`.
Источник оценки — NVD (CVSSv3/severity из отчёта ODC). Статус «исправлена» — обновление в
коммите `c9fa01f`: Spring Boot `3.5.4 → 3.5.16`, Tomcat `10.1.43 → 10.1.63`,
Log4j `2.24.3 → 2.25.6`, Jackson `2.19.2 → 2.21.4`, Thymeleaf `3.1.3 → 3.1.5`,
`dom4j:dom4j:1.6.1 → org.dom4j:dom4j:2.1.4`.

| CVE | Компонент:версия | Уровень / CVSSv3 | CWE | Исправлено в | Путь включения | Применимость | Статус / коммит |
|---|---|---|---|---|---|---|---|
| CVE-2020-10683 | dom4j:dom4j:1.6.1 | CRITICAL / CVSSv3 9.8 | CWE-611 | 2.0.3 | прямая зависимость | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2025-48989 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-404 | 10.1.44 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2025-55752 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-23 | 10.1.45 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2025-55754 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.6 | CWE-150 | 10.1.45 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2025-66614 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-20,CWE-295 | 10.1.50 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-22731 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | HIGH / CVSSv3 8.1 | CWE-306,CWE-288 | 3.5.12 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-22733 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | HIGH / CVSSv3 8.1 | CWE-288 | 3.5.12 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-24734 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-20,CWE-295,NVD-CWE-noinfo | 10.1.52 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-24880 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-444 | 10.1.53 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-29145 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-287 | 10.1.53 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-29146 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-642,CWE-1240,CWE-209 | 10.1.53 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-34479 | org.apache.logging.log4j:log4j-api:2.24.3 | HIGH по CVSSv3 7.5 (ODC severity MEDIUM: CVSSv4 6.9) | CWE-116 | 2.25.4 | starter-web -> starter -> starter-logging -> log4j-to-slf4j -> log4j-api | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-34483 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-116 | 10.1.54 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-34487 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-532 | 10.1.54 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40477 | org.thymeleaf:thymeleaf:3.1.3.RELEASE | CRITICAL / CVSSv3 9.0 | CWE-917,CWE-1336 | 3.1.4 | starter-thymeleaf -> thymeleaf-spring6 -> thymeleaf | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40478 | org.thymeleaf:thymeleaf:3.1.3.RELEASE | CRITICAL / CVSSv3 9.0 | CWE-917,CWE-1336 | 3.1.4 | starter-thymeleaf -> thymeleaf-spring6 -> thymeleaf | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40971 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | CRITICAL / CVSSv3 9.1 | CWE-295 | 3.5.14 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40972 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | HIGH / CVSSv3 7.5 | CWE-208 | 3.5.14 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40973 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | HIGH / CVSSv3 7.0 | CWE-377 | 3.5.14 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40974 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | CRITICAL / CVSSv3 9.8 | CWE-295 | 3.5.14 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-40975 | org.springframework.boot:spring-boot:3.5.4 (CPE также на starter-data-jpa, starter-thymeleaf) | HIGH / CVSSv3 7.5 | CWE-338,CWE-330 | 3.5.14 | starter-web -> starter -> spring-boot | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41284 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-770 | 10.1.55 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41293 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.8 | CWE-20 | 10.1.55 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41838 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-330 | 6.2.18.1 | starter-web -> spring-web -> spring-beans -> spring-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41842 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-400 | 6.2.18.1 | starter-web -> spring-web -> spring-beans -> spring-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41848 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-1333 | 6.2.18.1 | starter-web -> spring-web -> spring-beans -> spring-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41850 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-407 | 6.2.18.1 | starter-web -> spring-web -> spring-beans -> spring-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41851 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-770 | 6.2.18.1 | starter-web -> spring-web -> spring-beans -> spring-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-41855 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.8 | CWE-502 | 6.2.18.1 | starter-web -> spring-web -> spring-beans -> spring-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-42498 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.3 | CWE-200 | 10.1.55 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-43512 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.8 | CWE-592 | 10.1.55 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-43513 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-178 | 10.1.55 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-43515 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-285 | 10.1.55 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-47884 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.8 | CWE-22 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47885 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-770 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47886 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-400 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | потенциально применима (ядро Spring); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47888 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-401 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47889 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-1275 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47890 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.8 | CWE-93 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47891 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.8 | CWE-770 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47892 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.8 | CWE-863 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-47893 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-209 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-53404 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.3 | CWE-670 | 10.1.56 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-53434 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-390 | 10.1.56 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-54512 | com.fasterxml.jackson.core:jackson-databind:2.19.2 | HIGH / CVSSv3 8.1 | CWE-502,CWE-184 | 2.21.4 | starter-web -> starter-json -> jackson-databind | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-54513 | com.fasterxml.jackson.core:jackson-databind:2.19.2 | HIGH / CVSSv3 8.1 | CWE-184 | 2.21.4 | starter-web -> starter-json -> jackson-databind | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-55276 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-670 | 10.1.56 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-59083 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-177 | >10.1.56 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-59084 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-1059 | >10.1.56 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-59282 | org.springframework:spring-core:6.2.9 | HIGH / CVSSv3 7.5 | CWE-400 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | потенциально применима (ядро Spring); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-59283 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.1 | CWE-913 | 6.2.20 | starter-web -> spring-web -> spring-beans -> spring-core | потенциально применима (ядро Spring); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-59313 | org.springframework:spring-core:6.2.9 | CRITICAL / CVSSv3 9.8 | CWE-93 | >6.2.19 | starter-web -> spring-web -> spring-beans -> spring-core | не применима (WebFlux/RSocket/Jetty/SSE/XSLT не используются); принятый риск | принятый риск (исключение до 2027-01-31) |
| CVE-2026-65182 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-863,CWE-284 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-65183 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 8.1 | CWE-367 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-65905 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.8 | CWE-294 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-65927 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-193 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-66422 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 8.1 | CWE-285 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-68525 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | CRITICAL / CVSSv3 9.1 | CWE-863 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-68569 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 8.1 | CWE-287 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |
| CVE-2026-68763 | org.apache.tomcat.embed:tomcat-embed-core:10.1.43 | HIGH / CVSSv3 7.5 | CWE-400 | 10.1.58 | starter-web -> starter-tomcat -> tomcat-embed-core | применима (компонент в runtime classpath); устранена обновлением | исправлена, `c9fa01f` |

`CVE-2026-34479` (`log4j-api:2.24.3`) имеет `severity=MEDIUM` из-за CVSSv4 6.9, но CVSSv3 7.5;
по учебному порогу CVSS >= 7.0 учитывается как блокирующая и устранена обновлением до 2.25.6.

### Принятый риск по Spring Framework 6.2.19

После обновления 12 перечисленных в таблице CVE остаются в Spring Framework 6.2.19:
`spring-framework.version` 6.2.20 в Maven Central нет (проверено 2026-12-25), а Spring Boot
3.5.16 — последняя версия ветки 3.5. Для них добавлено точечное исключение
`docs/dependency-check-suppressions.xml`: только указанные 12 CVE для
`org.springframework:spring-*@6.2.19`, срок пересмотра `until="2027-01-31"`, ответственный —
Кирилл Южаков (k-yu-yuzhakov-edu-mtuci-ru). Новые CVE и другие версии не подавляются.
Применимость: 7 из 12 относятся к WebFlux/RSocket/Jetty/SSE/XSLT и в MVC-приложении не
задействованы; остальные имеют статус «принятый риск» до выхода 6.2.20. Исключение не
отключает анализ SCA и не скрывает контрольную находку `commons-text` (см. выше).

### SBOM (CycloneDX)

- Файл: `../evidence/lab3/after/bom.json` (CycloneDX JSON 1.6, 102 компонента, корневой
  компонент `ru.mtuci:course-management:0.0.1-SNAPSHOT`), SHA256
  `5eb04cbe4fdf1107aea60302f32f4aa4ec4ff37b0e11da9117dfbff31ebdaefe`
  (`after/bom.json.sha256`); метаданные коммита и версии — `after/sbom-meta.txt`.
- Валидация: `cyclonedx-cli 0.33.1 validate --input-version v1.6 --fail-on-errors` →
  `BOM validated successfully`; `jsonschema 4.26.0` + официальная `bom-1.6.schema.json` →
  `schema_validation: OK` (`after/bom-validation.txt`).
- Сверка с деревом Maven: 102 компонента SBOM и 102 компонента дерева совпадают полностью;
  проверены, в том числе, транзитивные `jackson-databind:2.21.4` (путь
  `starter-web -> starter-json -> jackson-databind`) и `tomcat-embed-core:10.1.63`
  (путь `starter-web -> starter-tomcat -> tomcat-embed-core`), прямые `dom4j:2.1.4`,
  `h2:2.3.232`. Цепочка CVE: `CVE-2020-10683` (dom4j 1.6.1, 9.8) → устранена переходом на
  `org.dom4j:dom4j:2.1.4`; `CVE-2026-54512` (jackson-databind 2.19.2, 8.1) → устранена
  переходом на `2.21.4` по цепочке выше.
- До обновления: `../evidence/lab3/bom.json` (103 компонента, SHA256
  `eab4f71d7bcc677a4c040d3278c6b406d97b31667dc23041dcd073da227d3c3c`) и
  `bom-validation.txt`.

