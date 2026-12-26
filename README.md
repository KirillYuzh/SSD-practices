# course-management

Учебное веб-приложение «Управление курсами» (Spring Boot 3.5.4, Thymeleaf, Spring Data JPA, H2).
Практическая работа 01 — организация репозитория и автоматизация сборки в GitFlic.

## Окружение

| Компонент     | Версия                                                      |
| ------------- | ----------------------------------------------------------- |
| JDK           | 21 (OpenJDK 21.0.13.1)                                      |
| Maven         | 3.9.9 (Maven Wrapper в репозитории)                         |
| Spring Boot   | 3.5.4                                                       |
| CI-образ      | `maven:3.9.9-eclipse-temurin-21`                            |
| Агент GitFlic | `registry.gitflic.ru/company/gitflic/runner:latest` (5.5.0) |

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

Конфигурация — `gitflic-ci.yaml`:

- образ `maven:3.9.9-eclipse-temurin-21`, `pull_policy: if-not-present`;
- стадия `build`, задача `build`, тег агента `practices`;
- шаги: `mvn -B clean verify`, запись `target/commit-sha.txt`, расчёт `target/jar-sha256.txt`;
- артефакты: JAR `target/course-management-*.jar`, отчёты `target/surefire-reports/`,
  `target/commit-sha.txt`, `target/jar-sha256.txt`, JUnit-отчёт;
- `artifacts.when: ALWAYS` — артефакты сохраняются и при падении задачи;
- `cache` для `.m2/repository/` (распределённый кэш экземпляра не настроен, поэтому сборка
  фактически выполняется на чистом checkout; запуск без кэша: переменная `NO_CACHE=1`);
- `ARTIFACT_DOWNLOAD_STRATEGY: "none"` — загрузка артефактов предыдущих задач отключена.

Параметры агента (без секретов): Docker executor, `network_mode: host`,
смонтирован `/var/run/docker.sock`, тома конфигурации и логов, теги `practices`,
`CONCURRENCY_MODE=CUSTOM` (4 потока). `REG_URL`/`REG_TOKEN` задаются в окружении контейнера
и в репозиторий не попадают.

## История коммитов

```text
* 05d976e (practice/01-build) test(lab-1): восстановлен тест contextLoads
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
