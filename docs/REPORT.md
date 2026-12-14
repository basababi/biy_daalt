# СҮЛЖЭЭНИЙ ПРОГРАМЧЛАЛ — БИЕ ДААЛТЫН АЖЛЫН ТАЙЛАН

**Сэдэв:** Системийн файл менежмент ба хяналтын аюулгүй байдлын веб систем боловсруулах (**SecFileGuard**)  
**Хичээл:** Сүлжээний програмчлал  
**Платформ:** Python 3.12 / 3.13, Flask HTTPS, Watchdog, SQLAlchemy + SQLite, Pandas, Docker Compose  

---

## 1. УДИРТГАЛ

Байгууллага болон хувь хүний мэдээллийн системд чухал тохиргооны файл, системийн скрипт, баримт бичигт зөвшөөрөлгүй өөрчлөлт оруулах, хортой код (`.exe`, `.ps1`, `.bat`, өргөтгөл хуурамчаар сольсон бинар файл) байршуулах, олон файлыг богино хугацаанд шифрлэн устгах (ransomware) зэрэг эрсдэлүүд түгээмэл тохиолддог. Ийм халдлага болон санамсаргүй өөрчлөлтийг цаг алдалгүй илрүүлэхийн тулд файл системийн үйл ажиллагааг бодит цагт ажиглах, файлын бүрэн бүтэн байдлыг криптограф хэшээр хянах, хэрэглэгчийн хандалтыг эрхийн түвшингээр хязгаарлах систем зайлшгүй шаардлагатай.

Энэхүү бие даалтын ажлаар **SecFileGuard** нэртэй **Клиент–Сервер** архитектуртай системийн файл менежмент ба аюулгүй байдлын хяналтын веб системийг боловсруулав. Систем нь:
1. Файл үүсгэх, өөрчлөх, устгах, зөөх үйлдлийг бодит цагт хянах (`agent.py` — Watchdog),
2. Лог бүртгэх ба криптограф SHA-256 хэш гинжээр логийн бүрэн бүтэн байдлыг хамгаалах,
3. Эрсдэл илрүүлэх 9 төрлийн аюулгүй байдлын дүрэм ажиллуулах (`secmon/risk_engine.py`),
4. Бодит цагийн веб хяналтын самбар (SOC Dashboard + SSE),
5. RBAC эрхийн удирдлага (`admin`, `analyst`, `viewer`),
6. `pandas` сан ашиглан `.xlsx`, `.csv`, `.html` тайлан боловсруулах,
7. Windows, macOS, Linux аль ч төхөөрөмж дээр ижил ажиллах **Docker + Docker Compose** орчин зэргийг бүрэн хэрэгжүүлсэн.

---

## 2. ОНОЛЫН ҮНДЭС

### 2.1 Файл системийн мониторинг ба Watchdog механизм
Python-ийн `watchdog` сан нь үйлдлийн системийн цөмөөс ирэх файл системийн үйл явдлыг (`on_created`, `on_modified`, `on_deleted`, `on_moved`) ажиглах cross-platform хийсвэрлэл олгодог:
- **Linux:** `inotify`
- **Windows:** `ReadDirectoryChangesW`
- **macOS:** `FSEvents`
- **PollingObserver:** Контейнержуулсан Docker орчинд хостын хавтас bind-mount хийгдэхэд `inotify` дохио дамжихгүй тохиолдлыг шийдвэрлэх зорилгоор үелэн шалгах горим ашигладаг.

Нэг файлыг хадгалах үед үйлдлийн систем олон удаагийн `modified` үйлдэл үүсгэж болдог тул **queue.Queue + worker thread + debounce** ашиглан үйл явдлыг нэгтгэн шүүж, callback-ийн гацалтаас сэргийлнэ.

### 2.2 Клиент–Сервер сүлжээний харилцаа, HTTPS ба SSE
- **REST API over HTTPS (TLS):** Агент ба сервер нь TCP/IP сүлжээн дээр X.509 сертификатаар шифрлэгдсэн HTTPS сувгаар JSON өгөгдөл солилцоно. Мөн сүлжээний тасалдлын үед өгөгдөл алдахгүйн тулд агент **Store-and-Forward** буфер (`agent_buffer.jsonl`) болон exponential backoff дахин оролдлого хэрэгжүүлнэ.
- **Server-Sent Events (SSE):** Веб хяналтын самбар руу шинэ файлын үйл явдал болон сэрэмжлүүлгийг хуудас дахин ачаалалгүй бодит цагт (`/api/stream`) түлхэнэ.

### 2.3 Аюулгүй байдлын үндсэн зарчмууд (OWASP Top 10 & NIST CSF)
- **RBAC (Role-Based Access Control — NIST PR.AC / OWASP A01 Broken Access Control):** Хэрэглэгчийн үйлдэл бүрийг серверийн талд эрхийн матрицаар (`admin`, `analyst`, `viewer`) шалгаж, зөвшөөрөлгүй хандалтыг `403 Forbidden` болгон аудит логт бичнэ.
- **Нууц үгийн хадгалалт (`bcrypt` — OWASP A02 / A07):** Нууц үгийг давстай удаашруулсан `bcrypt` алгоритмаар хэшлэж хадгална. Олон буруу оролдлого хийвэл бүртгэлийг түр түгжинэ (Brute-force protection).
- **Өгөгдлийн бүрэн бүтэн байдал (`SHA-256` Baseline & Audit Hash Chain — NIST DE.CM / PR.DS):**
  - Файл бүрийн батлагдсан `SHA-256` хэшийг хадгалж, өөрчлөлт орсон эсэхийг тулгана.
  - Аудит лог бүр `entry_hash = SHA256(prev_hash | timestamp | actor | role | ip | action | target | status | details)` байдлаар өмнөх мөртэй холбогдож, лог хуурамчаар засагдсан эсэхийг математик баталгаагаар илрүүлнэ.
- **Path Traversal хамгаалалт (OWASP A01):** Хэрэглэгчээс ирэх бүх замыг `Path.resolve()` болон `is_relative_to()` ашиглан зөвхөн хяналтын хавтас дотор хязгаарлана.
- **Масклагдсан файлын Magic-Byte шинжилгээ:** Файлын эхний байтууд (`MZ`, `\x7fELF`, `#!`) нь нэрлэсэн өргөтгөлтэй (`.txt`, `.png`, `.pdf`) зөрчилдөж байгаа эсэхийг шалгана.

---

## 3. СИСТЕМИЙН АРХИТЕКТУР

### 3.1 Ерөнхий бүрэлдэхүүн ба өгөгдлийн урсгал

```mermaid
flowchart LR
    W["watched/ хавтас"] --> AG["agent.py (Watchdog + Queue + SHA-256)"]
    AG -->|"HTTPS + X-Agent-Token + HMAC-SHA256"| SRV["server.py (Flask REST API + RBAC)"]
    AG -.->|"Сервер тасарвал"| BUF["agent_buffer.jsonl"]
    SRV --> RE["secmon/risk_engine.py (9 дүрэм)"]
    RE --> DB[("database.db (SQLAlchemy + WAL)")]
    SRV --> AUD["Hash-Chained Audit Log"]
    SRV --> REP["secmon/reporting.py (Pandas Export)"]
    SRV -->|"SSE /api/stream"| UI["Веб Хяналтын Самбар (SOC UI)"]
```

### 3.2 Docker контейнержуулсан архитектур (Cross-Platform)
Систем нь Windows, macOS (Intel / ARM64), Linux бүх төхөөрөмж дээр нэг стандартаар ажиллахын тулд `python:3.12-slim` суурьтай 2 тусгаарлагдсан сервис ашиглана (`compose.yaml`):
1. **`secmon-server`:** Non-root (`UID 10001`), `cap_drop: ALL`, `no-new-privileges: true`, локал `127.0.0.1:8443` порт дээр HTTPS үйлчилгээ үзүүлнэ. Өгөгдлийн сан, лог, тайлан, сертификат нь тусгай Docker volume дээр хадгалагдана.
2. **`secmon-agent`:** Server эрүүл (`service_healthy`) болсны дараа ажиллаж, `./watched` болон `/app/certs`-ийг **зөвхөн унших (`:ro`)** эрхээр холбож `PollingObserver`-оор хяналт гүйцэтгэнэ.

### 3.3 Өгөгдлийн сангийн бүтэц (`database.db`)
SQLAlchemy ORM ашиглан 8 хүснэгтийг зохион байгуулсан:
- `users`: Хэрэглэгч, `bcrypt` хэш, `role`, `failed_attempts`, `locked_until`
- `agents`: Холбогдсон агентын ID, OS, Watchdog backend, статус (`ONLINE`/`OFFLINE`)
- `file_baselines`: Батлагдсан файлын `relative_path`, `sha256_hash`, төлөв (`MATCHED`/`MODIFIED`/`MISSING`/`QUARANTINED`/`UNTRACKED`)
- `file_events`: Бүртгэгдсэн бүх файлын үйл явдал, өмнөх ба дараах SHA-256, эрсдэлийн оноо, шалтгаан
- `security_alerts`: Илэрсэн зөрчлийн мэдэгдэл, түвшин, шийдвэрлэлтийн төлөв
- `audit_logs`: Хэрэглэгч ба системийн үйлдлийн хэш гинжин бүртгэл (`prev_hash`, `entry_hash`)
- `detection_rules`: Идэвхжүүлэх/унтраах боломжтой 9 илрүүлэлтийн дүрэм
- `report_records`: Үүсгэсэн тайлангийн мета өгөгдөл ба SHA-256 шалгах нийлбэр

---

## 4. КОДЫН ТАЙЛБАР

| Файл / Модуль | Үндсэн үүрэг ба гол функцууд |
|---|---|
| `server.py` | `create_app()` үйлдвэр функцээр Flask HTTPS сервер (`KeepAliveHandler` HTTP/1.1 + `TCP_NODELAY` + `gzip`), CSRF хамгаалалт, `@require_permission` RBAC decorator, `EventBroker` (SSE), SSR анхны өгөгдөл (`initial_data`), `.docx`/бинар уншилтын хамгаалалт, агентын өгөгдөл хүлээн авах `/api/agent/*`, файл менежмент/тусгаарлах API болон вэб хуудсуудыг ажиллуулна. |
| `agent.py` | `select_observer()` нь орчноос хамааран `PollingObserver` эсвэл native `Observer` сонгоно. `QueuedWatchdogHandler` нь callback дотор блоклохгүйгээр `queue.Queue` рүү үйл явдлыг илгээнэ. `FileMonitorAgent` нь SHA-256 тооцож, `sign_agent_payload()`-ээр HMAC гарын үсэг зурж сервер рүү дамжуулна; тасарвал `agent_buffer.jsonl`-д хадгална. |
| `secmon/security.py` | `hash_password` / `verify_password` (`bcrypt`), `validate_password_strength`, `safe_resolve_under` (path traversal хориг), `compute_sha256`, `inspect_magic_bytes`, `compute_audit_entry_hash`, `verify_agent_request`. |
| `secmon/risk_engine.py` | `RiskEngine.evaluate()` нь 9 дүрмээр (`RULE_BASELINE_TAMPER`, `RULE_MAGIC_MASQUERADE`, `RULE_DOUBLE_EXTENSION`, `RULE_SUSPICIOUS_EXT`, `RULE_SENSITIVE_PATTERN`, `RULE_BURST_ACTIVITY`, `RULE_UNAPPROVED_EXT`, `RULE_LARGE_FILE`, `RULE_OFF_HOURS`) эрсдэлийг 0–100 оноогоор үнэлж `SecurityAlert` үүсгэнэ. |
| `secmon/reporting.py` | `generate_security_report()` нь `pandas.DataFrame` болон `openpyxl` ашиглан олон хуудастай Excel (`.xlsx`), UTF-8-SIG `.csv`, болон `.html` тайлан үүсгэнэ. |
| `secmon/certs.py` | `ensure_tls_certs()` нь `cryptography` сан ашиглан SAN (`localhost`, `server`, `127.0.0.1`) бүхий 2048-бит RSA X.509 сертификат үүсгэнэ. |
| `templates/` ба `static/` | `base.html`, `login.html`, `dashboard.html`, `files.html`, `alerts.html`, `logs.html`, `rules.html`, `users.html`, `reports.html`, offline цэвэр цагаан/маргад ногоон Bento загвар (Light/Dark горим), HiDPI Canvas графикууд (`charts.js`), `Ctrl+K` хайлт, SSE болон CSRF-тэй JS клиент (`app.js`). |

---

## 5. ТУРШИЛТЫН ҮР ДҮН

### 5.1 Автоматжуулсан нэгж болон интеграцийн тест (`pytest`)
`python -m pytest -v` командаар системийн аюулгүй байдал болон үйл ажиллагааг шалгасан бүх **9** тест амжилттай (100%) давсан:

1. `test_password_hashing_and_policy` — Нууц үгийн бодлого болон хэш баталгаажуулалт (**PASSED**)
2. `test_path_traversal_and_magic_bytes` — `../../etc/passwd`, `/etc/passwd` халдлагыг хориглох ба хуурамч `.txt` доторх `MZ` толгойг илрүүлэх (**PASSED**)
3. `test_tls_certificate_generation` — X.509 сертификат, хувийн түлхүүр үүсгэлт (**PASSED**)
4. `test_risk_engine_rules` — Baseline өөрчлөлт, давхар өргөтгөл, `.env` эмзэг файл, масс өөрчлөлт (burst) дүрмүүд (**PASSED**)
5. `test_rbac_and_lockout` — `viewer`/`analyst`/`admin` эрхийн хязгаарлалт ба 3 буруу оролдлогын дараах түгжээ (**PASSED**)
6. `test_file_lifecycle_quarantine_reports_and_audit_chain` — Сэжигтэй `.ps1` файл үүсгэлт, тусгаарлах, сэргээх, `.xlsx`/`.csv`/`.html` тайлан татах, DB-ийн аудит мөрийг санаатай өөрчлөхөд `broken_ids: [1]` гэж илрүүлсэн (**PASSED**)
7. `test_agent_auth_and_live_watchdog_integration` — Буруу токентой агентыг `401`-ээр буцаах, бодит Watchdog агент файл үүсэлт ба суурь файлын өөрчлөлтийг илрүүлэх, offline буфер сэргээлт (**PASSED**)
8. `test_ui_templates_rules_users_and_https_agent_tls` — Бүх 7 веб хуудасны рендер, дүрэм/хэрэглэгчийн CRUD, бүрэн скан, болон бодит **HTTPS + TLS сертификат баталгаажуулалттай** Watchdog агентын харилцаа (**PASSED**)
9. `test_docx_and_binary_readonly_preview` — `.docx` баримтаас цэвэр текст задалж зөвхөн унших горимоор харуулах, бинар файл эвдрэлээс сэргийлэх болон `/api/files/download` таталтын шалгалт (**PASSED**)

### 5.2 Бодит HTTPS сервер ба Watchdog агентын ажиглалтын үр дүн
`server.py` ба `agent.py`-ийг бодит процессоор ажиллуулж `watched/` хавтас дээр туршилт хийхэд дараах үр дүн гарсан:
- **Серверийн төлөв:** `/health` → `{"https": true, "status": "ok"}`, Агент → `ONLINE`, Backend → `PollingObserver(1.0s)`.
- **Туршилтын үйлдлүүд ба илрүүлэлт (нийт 7 үйл явдал):**
  1. `lab_experiment.txt` үүсгэх → `created` (`LOW`)
  2. `lab_experiment.txt` өөрчлөх → `modified` (`LOW`)
  3. `test_probe.ps1` үүсгэх → `created` (`HIGH`, `RULE_SUSPICIOUS_EXT` сэрэмжлүүлэг үүссэн)
  4. Батлагдсан `system_policy.txt` өөрчлөх → `modified` (`CRITICAL`, `RULE_BASELINE_TAMPER` сэрэмжлүүлэг үүссэн)
  5. `test_probe.ps1`, `lab_experiment.txt` устгах → `deleted` (`LOW`)
  6. `system_policy.txt`-г эх утга руу буцаан baseline батлахад → `compliance_pct: 100.0%`
- **Тайлан боловсруулалт:** `.xlsx` (9 мөр), `.csv` (7 мөр), `.html` (9 мөр) файлууд `reports/` хавтсанд SHA-256 баталгаажуулалттай үүссэн.
- **Аудит гинжин шалгалт:** `/api/audit/verify` → `{"valid": true, "total_entries": 6, "broken_ids": []}`.

---

## 6. ДҮГНЭЛТ

Бие даалтын хүрээнд **SecFileGuard** системийн файл менежмент ба аюулгүй байдлын хяналтын клиент–сервер веб системийг шаардлагын дагуу бүрэн хөгжүүлж, туршилтаар баталгаажууллаа. Watchdog сан дээр суурилсан олон урсгалтай (queue + worker) агент нь хоёр чиглэлт хамгаалалттай HTTPS сувгаар мэдээлэл дамжуулж, эрсдэлийн хөдөлгүүр нь файлын бүрэн бүтэн байдлын зөрчил, сэжигтэй өргөтгөл, хуурамч бинар толгой болон масс өөрчлөлтийг бодит цагт илрүүлэн веб самбарт харуулж байна. Мөн Docker Compose ашиглан root бус эрхтэй, тусгаарлагдсан орчинд ямар ч үйлдлийн систем дээр шууд ажиллах боломжийг бүрдүүллээ.

---

## 7. НОМ ЗҮЙ

1. Python Software Foundation. *Python 3.12/3.13 Standard Library Documentation* (`hashlib`, `hmac`, `sqlite3`, `logging`, `queue`, `pathlib`). https://docs.python.org/3/
2. Watchdog Developers. *Python Watchdog Documentation*. https://python-watchdog.readthedocs.io/
3. Pallets Projects. *Flask Web Framework Documentation*. https://flask.palletsprojects.com/
4. SQLAlchemy Authors. *SQLAlchemy 2.0 Documentation*. https://docs.sqlalchemy.org/
5. OWASP Foundation. *OWASP Top 10:2021 — Web Application Security Risks*. https://owasp.org/Top10/
6. National Institute of Standards and Technology. *NIST Cybersecurity Framework (CSF) 2.0*. https://www.nist.gov/cyberframework
7. Docker Inc. *Docker & Docker Compose Documentation*. https://docs.docker.com/
