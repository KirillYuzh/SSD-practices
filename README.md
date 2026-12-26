# course-management

Учебное веб-приложение «Управление курсами» (Spring Boot 3.5.16, Thymeleaf, Spring Data JPA, H2).
Практические работы 01–04: организация репозитория, автоматизация сборки, поиск секретов и SAST, SCA и SBOM, сборка и проверка Docker-образа.

Автор: Кирилл Южаков (k-yu-yuzhakov-edu-mtuci-ru), МТУСИ, РБПО.
Учебная группа: не указана в выданных материалах.

## Окружение

| Компонент        | Версия                                                      |
| ---------------- | ----------------------------------------------------------- |
| JDK              | 21 (OpenJDK 21.0.13.1)                                      |
| Maven            | 3.9.9 (Maven Wrapper в репозитории)                         |
| Spring Boot      | 3.5.16 (в lab 2 — 3.5.4)                                    |
| CI-образ         | `maven:3.9.9-eclipse-temurin-21`                            |
| Gitleaks         | 8.30.1 (`zricethezav/gitleaks:v8.30.1`)                     |
| Semgrep CE       | 1.190.0 (`semgrep/semgrep:1.190.0`)                         |
| Dependency-Check | OWASP Maven Plugin 13.1.0 (движок 13.1.0)                   |
| CycloneDX        | Maven Plugin 2.9.3, CLI 0.33.1, JSON 1.6                    |
| Docker           | 27.4.0                                                      |
| Trivy            | 0.77.0 (`aquasec/trivy:0.77.0`)                             |
| Базовый JRE      | `eclipse-temurin:21.0.13.1_2-jre-jammy@sha256:c4967903...`  |
| Агент GitFlic    | `registry.gitflic.ru/company/gitflic/runner:latest` (5.5.0) |

## Локальная сборка и запуск

```sh
# сборка, тесты и упаковка без пропуска тестов
mvn clean verify

# либо через Maven Wrapper
./mvnw clean verify

# запуск JAR
java -jar target/course-management-0.0.1-SNAPSHOT.jar
```

После запуска приложение доступно на `http://localhost:8080`.
Демо-учётные записи из `src/main/resources/data.sql`: `teacher` / `password`, `student` / `password`.

## Структура конвейера

Конфигурация — `gitflic-ci.yaml`, стадии `secrets → build → sast → sca → sbom → image → scan → publish`:

- `secrets` (Gitleaks 8.30.1): дерево и история `HEAD` с `--redact` и правилами `.gitleaks.toml`
  (дефолтные + учебное правило `mtuci-training-secret`), `GIT_DEPTH: "0"` — полная история;
  любая находка или техническая ошибка блокирует `build`; артефакты — `reports/gitleaks-*.json`;
- `build` (`maven:3.9.9-eclipse-temurin-21`): `mvn -B clean verify`, запись
  `target/commit-sha.txt`, расчёт `target/jar-sha256.txt`; артефакты — JAR,
  `target/surefire-reports/`, `commit-sha.txt`, `jar-sha256.txt`, JUnit-отчёт;
- `sast` (Semgrep CE 1.190.0): правила `.semgrep/java.yml` (зафиксированный снимок `p/java`,
  60 правил от 2026-12-25) и `.semgrep/project.yml` (dom4j SAXReader, RestTemplate); порог:
  `ERROR` = High/Critical блокирует, `WARNING` = Medium, `INFO` = Low; техническая ошибка
  (ненулевой код, пустой отчёт, непустой `errors`) блокирует задачу; артефакты —
  `reports/semgrep.json`, логи и метаданные;
- `sca` (OWASP Dependency-Check 13.1.0): дерево Maven в `reports/dependency-tree.txt`,
  отчёты HTML/JSON, порог `CVSSv3 >= 7.0` (`failBuildOnCVSS=7`), `failOnError=true`;
  техническая ошибка (нет отчёта/исключение) и HIGH/CRITICAL блокируют продвижение;
  кэш базы NVD — `.odc-data/` (cache job `sca`), источник — NVD datafeed 2.0;
  охват `compile/runtime/provided`, тестовый scope исключён (`skipTestScope=true`);
  артефакты — `reports/` (`dependency-check-report.*`, `sca-meta.txt`, `sca-db-info.txt`);
- `sbom` (CycloneDX Maven Plugin 2.9.3): `makeAggregateBom` в JSON 1.6,
  `includeTestScope=true`, `reports/bom.json` + `bom.json.sha256` + `sbom-meta.txt`
  (SHA коммита, версия приложения, версия инструмента);
- `container-image` (`docker:27.5.1-cli`): сборка образа с `--build-arg GIT_REVISION=$CI_COMMIT_SHA`
  и `APP_VERSION=0.0.1-SNAPSHOT`, сверка SHA256 JAR внутри/вне образа, `docker save` архива,
  `reports/image-archive.sha256`, `reports/image-meta.txt`;
- `image-scan` (Trivy 0.77.0): отдельно `trivy config` для Dockerfile и `trivy image --input`
  для архива с `--ignorefile docs/trivyignore.yaml`, порог HIGH/CRITICAL; отсутствие
  отчёта трактуется как техническая ошибка; артефакты — `reports/trivy-*.json`;
- `publish` (`docker:27.5.1-cli`): только из `main` и только после `secrets`, `build`, `sast`,
  `sca`, `sbom`, `container-image`, `image-scan`; проверяет отчёты Trivy, загружает архив,
  `docker login` с `REGISTRY_USER`/`REGISTRY_PASSWORD` (вне репозитория), push с тегом
  `$CI_COMMIT_SHA`, сохраняет `RepoDigest`;
- `artifacts.when: ALWAYS` — артефакты сохраняются и при падении задачи;
- `cache` для `.odc-data/` в задаче `sca`; кэш Maven не используется, сборка выполняется
  на чистом checkout (запуск без кэша: переменная `NO_CACHE=1`).

Параметры агента (без секретов): Docker executor, `network_mode: host`,
смонтирован `/var/run/docker.sock`, тома конфигурации и логов, теги `practices`,
`CONCURRENCY_MODE=CUSTOM` (4 потока). `REG_URL`/`REG_TOKEN` задаются в окружении контейнера
и в репозиторий не попадают. Задачам `container-image`/`publish` нужен доступ к Docker CLI
агента (сокет уже смонтирован; привилегии агента не менялись).

## Практическая работа 2 — секреты и SAST

- Правила поиска секретов: `.gitleaks.toml` (`[extend] useDefault = true` + правило
  `mtuci-training-secret`, regex `MTUCI_SECRET_[A-Za-z0-9]{8,}`).
- Локальное воспроизведение проверок:

```sh
# секреты: дерево и история текущей ветки, маскированный JSON
docker run --rm -v "$PWD:/repo" -w /repo zricethezav/gitleaks:v8.30.1 \
  gitleaks dir --config .gitleaks.toml --redact -f json -r reports/gitleaks-dir.json .
docker run --rm -v "$PWD:/repo" -w /repo zricethezav/gitleaks:v8.30.1 \
  gitleaks git --config .gitleaks.toml --redact -f json -r reports/gitleaks-history.json --log-opts=HEAD .

# SAST: фиксированные Java/web-правила
semgrep scan --no-rewrite-rule-ids --config .semgrep/java.yml --config .semgrep/project.yml \
  --json --metrics=off --output reports/semgrep.json src
```

- Контрольные ветки (локально, в `main` не сливаются): `test/02-control-secret` —
  синтетический неработающий секрет `MTUCI_SECRET_...`, обнаружен в дереве и истории; после
  удаления строки новым коммитом дерево чистое, история продолжает блокировать запуск;
  `test/02-control-sast` — контрольный XXE, правило `mtuci.java.xxe.saxreader` даёт
  `SAST errors: 0 blocking: 1` (exit 1).
- Исправления: XXE (`XmlController`), SSRF (`ProxyController`, `CourseController`) через
  `UrlSafety.requirePublicHttpsUrl`, SQL-инъекция (`CourseService`) — коммит `602d81a`;
  регрессионные тесты `SecurityRegressionTests` — коммит `763892f`; Semgrep после
  исправления: 0 находок. Подробный журнал — `docs/security-findings.md`.
- Локальные отчёты проверок: `../evidence/lab2/` (`semgrep-before.json`,
  `semgrep-after.json`, `gitleaks-dir.json`, `gitleaks-clean-history.json`,
  `control-secret-step1-*.json`, `control-secret-step2-*.json`, `control-sast-*.json`).

## Практическая работа 3 — SCA и SBOM

- Плагины в `pom.xml`: `org.owasp:dependency-check-maven:13.1.0` (HTML/JSON,
  `failBuildOnCVSS=7`, `failOnError=true`, `skipTestScope=true`, datafeed NVD 2.0,
  каталог базы `.odc-data/`) и `org.cyclonedx:cyclonedx-maven-plugin:2.9.3`
  (JSON 1.6, `makeAggregateBom`, `includeTestScope=true`).
- Локальное воспроизведение:

```sh
# дерево зависимостей
mvn -B dependency:tree -DoutputFile=reports/dependency-tree.txt

# SCA с локальным кэшем базы; без -DdataDirectory используется .odc-data/
mvn -B org.owasp:dependency-check-maven:13.1.0:check -DdataDirectory=.odc-data

# SBOM и его контрольная сумма
mvn -B org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom \
  -DoutputFormat=json -DoutputName=bom -DoutputDirectory=reports -DincludeTestScope=true
sha256sum reports/bom.json > reports/bom.json.sha256

# валидация SBOM (CycloneDX CLI 0.33.1)
cyclonedx-cli validate --input-file reports/bom.json --input-version v1.6 --fail-on-errors
```

- Порог: `CVSSv3 >= 7.0` (HIGH/CRITICAL); любая техническая ошибка/отсутствие отчёта
  блокирует задачу. Исключения — только `docs/dependency-check-suppressions.xml`:
  12 конкретных CVE для `org.springframework:spring-*@6.2.19`, срок пересмотра
  `2027-01-31` (Spring 6.2.20 в Maven Central отсутствует на 2026-12-25).
- Исправление зависимостей (коммит `c9fa01f`): Spring Boot `3.5.4 → 3.5.16`,
  Tomcat `10.1.43 → 10.1.63`, Log4j `2.24.3 → 2.25.6`, Jackson `2.19.2 → 2.21.4`,
  Thymeleaf `3.1.3 → 3.1.5`, `dom4j:dom4j:1.6.1 → org.dom4j:dom4j:2.1.4`.
  Итог: до обновления 74 записи CVSSv3 >= 7.0 (60 уникальных CVE), после — 12 уникальных
  CVE только в Spring Framework 6.2.19 (принятый риск), 0 блокирующих с исключением.
- Контрольная ветка `test/03-control-sca` (коммит `d3f490f`, не сливается): добавлена
  `org.apache.commons:commons-text:1.9` → ODC exit 1, `CVE-2022-42889` CRITICAL 9.8.
  Технический отказ (`NoDataException`, exit 1) — `../evidence/lab3/odc-technical-failure.log`.
- Доказательства: `../evidence/lab3/` — отчёты до/после (`dependency-check-report.*`,
  `after/dependency-check-report.*`, `after/dependency-check-raw.*`), деревья
  (`dependency-tree.txt`, `after/dependency-tree-after.txt`), SBOM до/после
  (`bom.json`, `after/bom.json` + SHA256), валидация (`bom-validation.txt`,
  `after/bom-validation.txt`), контроль (`control-sca/`), метаданные (`after/sca-meta.txt`,
  `after/sbom-meta.txt`). Подробный разбор — `docs/security-findings.md`.

## Практическая работа 4 — Docker-образ, проверка и публикация

- Dockerfile: базовый JRE
  `eclipse-temurin:21.0.13.1_2-jre-jammy@sha256:c49679030e6d840bd2ec87f6f0fe4bef44f788db4b80128c2b09f71563aa1a7f`,
  пользователь `10001:10001` (не root), `WORKDIR /app`, метки
  `org.opencontainers.image.revision/version`, `ENTRYPOINT ["java","-jar","/app/app.jar"]`.
  `.dockerignore` исключает `.git`, `.env*`, `src`, `target/*` кроме JAR, отчёты и локальные кэши.
- Реестр: `gitflic.mtuci.ru/project/k-yu-yuzhakov-edu-mtuci-ru/practices/course-management`,
  пользователь `k-yu-yuzhakov-edu-mtuci-ru`, пароль — `TRANSPORT_TOKEN`/`REGISTRY_PASSWORD`
  вне репозитория; в CI — переменные `REGISTRY_USER`/`REGISTRY_PASSWORD`. Реестр GitFlic
  в этой среде недоступен, публикация воспроизведена локально через архив и digest.
- Локальное воспроизведение:

```sh
mvn clean verify
SHA=$(git rev-parse HEAD)
docker build --build-arg APP_VERSION=0.0.1-SNAPSHOT --build-arg GIT_REVISION="$SHA" \
  -t "course-management:$SHA" .
docker run --rm --entrypoint sha256sum "course-management:$SHA" /app/app.jar
docker save "course-management:$SHA" -o image.tar
sha256sum image.tar
# Trivy 0.77.0
trivy config --severity HIGH,CRITICAL --exit-code 1 Dockerfile
trivy image --input image.tar --ignorefile docs/trivyignore.yaml \
  --severity HIGH,CRITICAL --exit-code 1
```

- До/после: исходный образ (коммит `01becc1`, JAR от `e71dd1a`) — `trivy config` exit 0,
  `trivy image` exit 1: 5 HIGH ОС + 12 Java HIGH/CRITICAL. Исправление `f237ae9`: базовый
  образ `21.0.13.1_2-jre-jammy` и `jackson-bom.version=2.21.10`; после без исключений —
  7 находок (6 уникальных CVE) только в Spring Boot 3.5.16 / Spring Framework 6.2.19;
  с `docs/trivyignore.yaml` — 0 HIGH/CRITICAL. SCA ODC после правки Jackson: exit 0
  (6 MEDIUM/LOW), SBOM 102 компонента:
  `2e49a61f397b1d36dcc068494ca46f0132abef56bffb5a68d948eaecf5f0ec8d`.
- Контроль: небезопасный исходный Dockerfile (`eclipse-temurin:21-jdk`, без `USER`) →
  DS-0002 HIGH, exit 1; исходный образ → exit 1; публикация заблокирована, тег `01becc1`
  в реестре отсутствует.
- Проверка образа: SHA256 JAR внутри/вне
  `9437a596dc62cca165b014b05b033eed9a5739ef5aadee5e1101679f69d8cef7`, uid `10001(app)`,
  smoke: `/actuator/health` → 200 `{"status":"UP"}`, `/login` → 200, `/` → 200. Архив
  `../evidence/lab4/after/image.tar` SHA256
  `6edcb720e9efbf913f72eaf6776ccdf8fba08ba4ea03d6183676ece6f19a8e52`, digest/ID
  `sha256:d1d1874a4b937b5146fb7e689c8acbea44cb39f870a35cc8f776c432c5f0530d`; после
  `docker load` образ запущен по digest и прошёл smoke-тест.
- Доказательства: `../evidence/lab4/initial/`, `../evidence/lab4/after/`,
  `../evidence/lab4/control/`. Подробный разбор и ограничения — `docs/security-findings.md`.

## История коммитов

```text
* (docs) docs(lab-4): обновлены README и журнал находок
* f237ae9 (practice/04-container) fix(lab-4): обновлены базовый образ и Jackson
* c2f4aa3 ci(lab-4): добавлены сборка, проверка и публикация образа
* 01becc1 feat(lab-4): добавлены Dockerfile и .dockerignore
* e71dd1a (practice/03-supply-chain) docs(lab-3): обновлены README и журнал находок
* c9fa01f fix(lab-3): обновлены уязвимые зависимости
* 739b530 ci(lab-3): добавлены SCA, SBOM и порог блокировки
* 4b2f613 (practice/02-code-security) docs(lab-2): обновлены README и журнал находок
* 763892f test(lab-2): добавлены регрессионные тесты безопасности
* 602d81a fix(lab-2): устранены XXE, SSRF и SQL-инъекция
* 7284a87 ci(lab-2): добавлены поиск секретов и SAST в конвейер
* cef479c (practice/01-build) docs(lab-1): обновлён README и подготовлены security findings
* 05d976e test(lab-1): восстановлен тест contextLoads
* 064238b fix(ci): значение artifacts.when для раннера 5.5.0
* bc9063a test(lab-1): добавлен намеренно падающий тест для проверки CI
* d7125b3 fix(ci): файл SHA коммита сохраняется после сборки
* 3f3921f ci(lab-1): отключена загрузка артефактов перед сборкой
* 4a522f4 fix(ci): возвращено значение artifacts.when для агента 4.4.2
* 373058e fix(ci): исправлено значение artifacts.when для агента
* cd106ca fix(ci): исправлена конфигурация кэша и запуск сборки
* 84b5dae ci(lab-1): сборка, тесты и упаковка на агенте
* 7c03fde (feature/tests) test(lab-1): добавлены тесты приложения
*   0c74cf7 (main) merge(lab-1): слияние feature/students в main
|\
| * a53f0b1 feat(lab-1): студенты
* |   a8e382a merge(lab-1): слияние feature/courses в main
|\ \
| |/
|/|
| * 5360e9b feat(lab-1): курсы
|/
*   357e917 merge(lab-1): слияние feature/base в main
|\
| * 968882b feat(lab-1): аутентификация
| * 797721d feat(lab-1): основа приложения
|/
* d82a5fb chore(lab-1): инициализация репозитория и .gitignore
* a1239be Первый коммит
```

(коммит с обновлением README и `docs/security-findings.md` добавлен поверх этой истории)

### SHA обязательных коммитов

| Коммит            | SHA                                        | Назначение                                                    |
| ----------------- | ------------------------------------------ | ------------------------------------------------------------- |
| Инициализация     | `d82a5fbee663aa3fcc37ed7923f00b706ce99018` | `.gitignore`                                                  |
| Основа приложения | `797721d27407f214221d9dd4413f9279a37771d2` | Maven Wrapper, `pom.xml`, каркас                              |
| Аутентификация    | `968882bf1246e12b44f95134cae15cbccd610b43` | `AuthController`, `UserService`, `User`, `login.html`         |
| Курсы             | `5360e9bdb3cdd8fa86614c58052ff6174739768e` | `CourseController`, `CourseService`, `Course`, `courses.html` |
| Студенты          | `a53f0b1facdecb323434fe7835fe33976114d690` | `StudentController`, `Student`, `students.html`               |
| Тесты             | `7c03fdede5f73dd340ab5927e30123697bb0276e` | `CourseManagementApplicationTests`                            |
| CI                | `84b5dae30e0599d175cca6a08f96b7d83d2b649a` | `gitflic-ci.yaml`                                             |

Слияния: `357e917` (feature/base), `a8e382a` (feature/courses), `0c74cf7` (feature/students).

## Запросы на слияние и контрольные запуски

- MR !1 (тесты, ожидает одобрения преподавателя): `feature/tests → main` —
  https://gitflic.mtuci.ru/project/k-yu-yuzhakov-edu-mtuci-ru/practices/-/merge-request/1
- MR !2 (лабораторная работа 01): `practice/01-build → main` —
  https://gitflic.mtuci.ru/project/k-yu-yuzhakov-edu-mtuci-ru/practices/-/merge-request/2

| Шаг | Подтверждение                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1–3 | Проект `k-yu-yuzhakov-edu-mtuci-ru/practices` (приватный), SSH-origin, автор коммитов `k-yu-yuzhakov-edu-mtuci-ru`; локально `mvn clean verify` успешно, JAR запускается по инструкции выше                                                                                                                                                                                                                                                |
| 4   | Конвейер 33 (push, `05d976e`): https://gitflic.mtuci.ru/project/k-yu-yuzhakov-edu-mtuci-ru/practices/ci-cd/pipeline/33                                                                                                                                                                                                                                                                                                                     |
| 5   | Артефакты задачи 44 (из конвейера 33): JAR, surefire-отчёт (1 тест, 0 ошибок), `commit-sha.txt` = `05d976ee5697c5afd8877882e15c310d14e136c9`, `jar-sha256.txt`                                                                                                                                                                                                                                                                             |
| 6   | Автозапуск по событиям: конвейер 33 (`PUSH`) и 34 (`MERGE_REQUEST_EVENT`) для `05d976e`; правила `main`: запрет прямого push/force push/удаления, слияние только через MR, требуется одобрение                                                                                                                                                                                                                                             |
| 7   | Падающий тест: коммит `bc9063ae2688deab50eb92f227fdf3cbae903543`, конвейер 30 `FAILED` (https://gitflic.mtuci.ru/project/k-yu-yuzhakov-edu-mtuci-ru/practices/ci-cd/pipeline/30), артефакт задачи 41 содержит surefire-отчёт `failures="1"`; восстановление `05d976e`, конвейеры 33/34 успешны; сборка без кэша — конвейер 35 (`NO_CACHE=1`, API): https://gitflic.mtuci.ru/project/k-yu-yuzhakov-edu-mtuci-ru/practices/ci-cd/pipeline/35 |
| 8   | README и `docs/security-findings.md` в этом репозитории                                                                                                                                                                                                                                                                                                                                                                                    |

## Безопасность

Выявленные при анализе приложения проблемы и рекомендации: `docs/security-findings.md`.
Секреты, токены и значения переменных окружения в репозитории не хранятся.
