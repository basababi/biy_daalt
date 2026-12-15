# SecFileGuard — тайланд ашиглах кодын мэдээлэл

Шалгалтын огноо: 2026-12-15. Энэ файлд кодын бодит мөрийн дугаар болон ажиллуулсан туршилтын үр дүнг тэмдэглэв. Нууц үг, токен, түлхүүрийн утгыг хуулж оруулаагүй. Эх кодод байхгүй тохиргоог **БАЙХГҮЙ** гэж тэмдэглэв.

## 1. Кодын тайлбар

### 1.1 Гол файлууд ба модулиуд

- `server.py` — Flask апп үүсгэх `create_app()` (`server.py:124-2067`), тохиргоо ба өгөгдлийн сан эхлүүлэх (`server.py:124-428`), файл үйл явдлыг эрсдэлээр үнэлж DB-д хадгалах (`server.py:430-568`), baseline integrity scan (`server.py:635-737`), login/RBAC (`server.py:801-980`), dashboard/REST/SSE болон агентын API (`server.py:984-1315`), file preview/download/create/upload/delete (`server.py:1341-1638`), alert/audit/rules/users/report API (`server.py:1791-2067`) хариуцна. Vercel/Gunicorn-д зориулсан top-level `app` экспорт `server.py:2083-2090`.
- `agent.py` — `select_observer()` native эсвэл polling observer сонгоно (`agent.py:36-56`); `QueuedWatchdogHandler` filesystem үйл явдлыг queue-д оруулна (`agent.py:58-108`); `FileMonitorAgent` HMAC хүсэлт, offline buffer, sync/heartbeat, debounce, SHA-256 тооцоолол, worker болон observer lifecycle-ийг удирдана (`agent.py:111-430`); CLI `main()` тусдаа процессоор агентыг асаана (`agent.py:432-470`).
- `secmon/__init__.py` — JSON тохиргоо унших, environment variable-аар override хийх `load_config()` (`secmon/__init__.py:14-60`), зам шийдэх `resolve_project_path()` (`:63-66`), тохиргоо хадгалах `save_config()` (`:69-75`).
- `secmon/security.py` — үүрэг/эрхийн матриц (`:25-67`), нууц үг хэш/шалгалт (`:70-102`), нууц үгийн бодлого (`:104-115`), RBAC helper (`:117-119`), path traversal хамгаалалт (`:122-138`), SHA-256 (`:140-155`), magic-byte шалгалт (`:157-187`), audit hash (`:189-214`), агентын HMAC (`:217-243`).
- `secmon/certs.py` — локал self-signed X.509 сертификат үүсгэх `ensure_tls_certs()` (`secmon/certs.py:17-74`); орчны нууцын утгыг env-ээс унших, шаардлагатай орчинд env хувьсагч байхгүй бол зогсох эсвэл local runtime файлд үүсгэх `get_or_create_secret()` (`:77-102`).
- `secmon/models.py` — SQLAlchemy загварууд: `User` (`:33-61`), `AgentNode` (`:63-95`), `FileBaseline` (`:97-122`), `FileEvent` (`:124-163`), `SecurityAlert` (`:165-200`), `AuditLog` (`:202-231`), `DetectionRule` (`:233-256`), `ReportRecord` (`:258-281`). Default detection rules (`:283-354`), PostgreSQL `DATABASE_URL` эсвэл local SQLite engine үүсгэх (`create_db_engine`, `:357-399`), хүснэгт болон дүрэм суулгах (`init_database`, `:402-422`).
- `secmon/risk_engine.py` — `RiskEngine` baseline зөрчил, magic byte, давхар/сэжигтэй өргөтгөл, эмзэг нэр, ransomware burst, файл хандалтын burst, allowlist, том файл, ажлын бус цагийн нөхцөлийг үнэлнэ (`secmon/risk_engine.py:39-292`). `AlertCandidate` ба `RiskEvaluation` нь үр дүнг илэрхийлнэ (`:19-37`).
- `secmon/reporting.py` — `generate_security_report()` файл үйл явдал, сэрэмжлүүлэг, baseline, audit мэдээллийг pandas-д цуглуулж CSV/XLSX/HTML тайлан гаргана (`secmon/reporting.py:18-146`); үүссэн тайлангийн SHA-256-г хадгална (`:134-145`).

### 1.2 Шаардсан бодит кодын хэсгүүд

### 1.1 Watchdog үйл явдал барих

Эх сурвалж: `agent.py:88-107`.

```python
        self.event_queue.put(
            {
                "event_type": event_type,
                "src_path": event.src_path,
                "relative_path": rel_src,
                "dest_path": rel_dest,
                "queued_at": time.monotonic(),
            }
        )

    def on_created(self, event: FileSystemEvent) -> None:
        self._enqueue("created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._enqueue("modified", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._enqueue("deleted", event)

    def on_moved(self, event: FileSystemEvent) -> None:
```

Энэ хэсэг үйл явдлыг queue-д оруулж, үүсгэх, өөрчлөх, устгах, зөөхийг ижил боловсруулагчид дамжуулж байна. Файлын харьцангуй замыг өмнөх мөрүүдэд шалгаж авдаг (`agent.py:72-87`).

### 1.2 SHA-256 тооцох

Эх сурвалж: `secmon/security.py:140-154`.

```python
def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str | None:
    """Compute SHA-256 digest of a file using streaming chunks."""
    if not file_path.exists() or not file_path.is_file():
        return None
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None
```

Файл байгааг шалгаад SHA-256-г хэсэгчилж уншиж тооцно. Файл унших үед OS алдаа гарвал `None` буцаана.

### 1.3 Эрсдэл үнэлэх

Эх сурвалж: `secmon/risk_engine.py:145-163`.

```python
        if rule_on("RULE_BASELINE_TAMPER", True) and baseline_hash:
            if event_type in {"deleted"}:
                bump(
                    "CRITICAL",
                    95,
                    "Батлагдсан суурь (baseline) файл устгагдлаа",
                    "RULE_BASELINE_TAMPER",
                    f"Суурь файл устгагдлаа: {norm_path}",
                )
            elif event_type in {"moved"}:
                bump(
                    "HIGH",
                    80,
                    "Батлагдсан суурь (baseline) файлын байршил/нэр өөрчлөгдлөө",
                    "RULE_BASELINE_TAMPER",
                    f"Суурь файл зөөгдлөө: {norm_path}",
                )
            elif event_type in {"modified", "integrity_scan"} and sha256_after and sha256_after != baseline_hash:
                bump(
```

Батлагдсан baseline-тай файлыг устгасан бол CRITICAL, зөөсөн бол HIGH эрсдэлд тооцно. Өөрчлөгдсөн файлын SHA-256 baseline-тай зөрвөл CRITICAL дүрэм ажиллана.

### 1.4 RBAC шалгах

Эх сурвалж: `server.py:801-819`.

```python
    def require_permission(permission: str) -> Callable:
        def decorator(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                is_api = request.path.startswith("/api/")
                if g.current_user is None:
                    if is_api:
                        return jsonify({"error": "Нэвтрэх шаардлагатай."}), 401
                    return redirect(url_for("login_page"))
                if not has_permission(g.current_user.role, permission):
                    with SessionLocal() as db:
                        append_audit(
                            db,
                            actor_username=g.current_user.username,
                            actor_role=g.current_user.role,
                            action="RBAC_ACCESS_DENIED",
                            target=request.path,
                            status="DENIED",
                            details=f"Шаардлагатай эрх: {permission}",
```

Хэрэглэгч нэвтрээгүй үед API 401 буцаана. Нэвтэрсэн хэрэглэгчид шаардлагатай эрх байхгүй бол DENIED аудит бичлэг нэмээд 403 буцаана; эрхийн матриц `secmon/security.py:25-67`-д байна.

### 1.5 Нууц үгийг bcrypt-ээр хэшлэх

Эх сурвалж: `secmon/security.py:70-80`.

```python
def hash_password(password: str) -> str:
    """Hash a password using bcrypt (primary) or scrypt fallback when bcrypt is unavailable."""
    if HAS_BCRYPT and bcrypt is not None:
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
        return hashed.decode("utf-8")

    logger.warning("bcrypt package not installed; using hashlib.scrypt fallback.")
    salt = os.urandom(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${derived.hex()}"

```

bcrypt бэлэн бол 12 rounds ашиглан хэш үүсгэнэ. bcrypt байхгүй үед scrypt fallback ажиллуулдаг; энэ удаагийн орчны ажиллагааны логт тэр fallback хэрэглэгдсэн.

### 1.6 Audit log-ийн хэш гинж

Эх сурвалж: `secmon/security.py:199-214`.

```python
) -> str:
    """Create a deterministic SHA-256 chain link for tamper-evident audit logging."""
    payload = "|".join(
        [
            prev_hash or "GENESIS",
            timestamp_iso,
            actor_username,
            actor_role,
            ip_address,
            action,
            target,
            status,
            details,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
```

Audit бичлэгийн өмнөх хэш, цаг, хэрэглэгч, role, IP, үйлдэл, зорилт, төлөв, дэлгэрэнгүйг нийлүүлж SHA-256 бодно. Өмнөх бичлэгийн хэш дараагийн бичлэгт дамждаг (`server.py:247-302`).

### 1.7 Агентын HMAC баталгаажуулалт

Эх сурвалж: `secmon/security.py:223-242`.

```python
    return mac.hexdigest()


def verify_agent_request(
    token_header: str,
    sig_header: str,
    ts_header: str,
    body_bytes: bytes,
    expected_token: str,
) -> bool:
    """Verify agent authentication token and optional HMAC signature in constant time."""
    if not expected_token or not token_header:
        return False
    if not hmac.compare_digest(token_header, expected_token):
        return False
    if sig_header:
        expected_sig = sign_agent_payload(expected_token, ts_header or "", body_bytes)
        if not hmac.compare_digest(sig_header, expected_sig):
            return False
    return True
```

Агентын хүсэлтийн signature нь timestamp болон body-г агуулсан HMAC-SHA256-аар шалгагдана (`secmon/security.py:217-223`). Сервер token болон signature-г constant-time харьцуулна; timestamp хуучирсан эсэхийг шалгах код байхгүй.

## 2. Даалгаврын шаардлагын тулгалт

| Шаардлага | Хэрэгжсэн эсэх | Файл:мөр ба нотолгоо |
|---|---|---|
| Файл үүсгэх үйлдэл бүртгэх | Тийм | `agent.py:98-107`; вебээс `server.py:1473-1552`; agent payload `server.py:1233-1246` |
| Файл устгах үйлдэл бүртгэх | Тийм | `agent.py:98-107`; вебээс `server.py:1600-1638` |
| Файл өөрчлөх үйлдэл бүртгэх | Тийм | `agent.py:98-107`; хэш өөрчлөлт `agent.py:309-360`; веб `server.py:1473-1598` |
| Файлд хандах үйлдэл бүртгэх | Тийм | preview `server.py:1341-1372`; таталт `server.py:1443-1471`; audit/event helper `server.py:570-592` |
| Хэрэглэгчийн үйл ажиллагааны бүртгэл | Тийм | `append_audit()` `server.py:247-302`; login/logout `server.py:870-980`; эрхгүй хандалт `server.py:801-829` |
| Зөвшөөрлийн хяналт | Тийм | `require_permission()` `server.py:801-829`; permission matrix `secmon/security.py:25-67` |
| Сэрэмжлүүлэг | Тийм | эрсдэлийн дүрэм `secmon/risk_engine.py:123-292`; үүссэн alert-ийг хадгалах/нийтлэх `server.py:430-568`; жагсаах API `server.py:1791-1798` |
| Тайлан | Тийм | export `secmon/reporting.py:18-146`; API `server.py:2031-2058` |
| Веб самбар | Тийм | маршрут/API `server.py:984-1135`, загвар `templates/dashboard.html`; dashboard page `server.py:1133-1165` |
| RBAC | Тийм | `secmon/security.py:25-67`, `server.py:801-829` |
| HTTPS | Тийм | локал TLS certificate `secmon/certs.py:17-74`; HTTPS асаах `server.py:184-201`, сервер `server.py:2093-2114`; Vercel дээр апп TLS-г өөрөө асаахгүй (`server.py:184-195`) |
| Password hashing | Тийм | bcrypt үндсэн арга, scrypt fallback `secmon/security.py:70-102`; dependency `requirements.txt:8` |
| Audit log | Тийм | SQLAlchemy AuditLog загвар `secmon/models.py:202-231`; хэшлэн нэмэх `server.py:247-302`; UI/API ба verify `server.py:1837-1861` |
| Integrity check | Тийм | SHA-256 `secmon/security.py:140-155`; baseline скан `server.py:635-737`; API `server.py:1679-1684`; audit chain verify `server.py:304-329` |

## 3. Шалгах асуултын хариу

### Вэбээс файл үзэх, татах үйлдэл audit log-д бичигддэг үү?

Тийм. `/api/files/content` амжилттай уншилтыг `FILE_READ`, `/api/files/download` таталтыг `FILE_DOWNLOAD` нэрээр `append_audit()`-д бичиж, мөн `accessed` төрлийн эрсдэлийн үйл явдал үүсгэнэ (`server.py:570-592`, `1341-1372`, `1443-1471`). Олдоогүй файлын оролдлого `NOT_FOUND`, path traversal оролдлого `DENIED` төлөвтэй бүртгэгдэнэ; traversal нь CRITICAL alert үүсгэнэ (`server.py:594-633`, `1345-1367`, `1447-1469`).

### Хэдэн удаа буруу нэвтрэхэд бүртгэл түгжигддэг вэ? Код, config, тест, README хооронд зөрүү байна уу?

Ердийн тохиргоо `config.json:11-12`-т 5 удаагийн алдааны дараа 10 минут түгжихээр байна. Код `server.py:904-910`-т тохиргооноос тоог уншдаг. README мөн 5 удаа гэж бичсэн (`README.md:14`). Тест тусгай орчинд `max_failed_logins=3`, `lockout_minutes=5` override хийж хурдан шалгадаг (`tests/test_secmon.py:34-44`, 190-197); энэ нь production config-той зөрчил биш, тестийн override юм.

### Bootstrap ашигласан уу?

**БАЙХГҮЙ.** `requirements.txt:1-9`-д Bootstrap package байхгүй, `templates/base.html:10-11` зөвхөн favicon болон төслийн өөрийн CSS-ийг холбоно. `static/css/style.css` бол төслийн өөрийн stylesheet.

### `requests` санг хаана ашигласан бэ?

`agent.py:170`-д `requests.Session()` үүсгэж, `agent.py:201-236`-д `/api/agent/*` руу JSON POST хүсэлт явуулах, TLS verify, retry/backoff хийхэд ашигладаг. Dependency нь `requirements.txt:7`.

### Анхдагч нууц үгийг солихыг шаарддаг уу?

**БАЙХГҮЙ.** Анхны хэрэглэгчийг environment variable эсвэл кодын fallback-аар үүсгэдэг (`server.py:340-375`). Шинээр нэвтрэхэд заавал солих `must_change_password` талбар/урсгал **БАЙХГҮЙ** (`secmon/models.py:33-46`); харин админ хэрэглэгчийн удирдлагын API-аар нууц үг шинэчилж болно (`server.py:1986-2010`). Нууц үгийн утгыг энэ тайланд хуулсангүй. Бодит deployment-д нууц утгуудыг environment variable-аар өөрчлөх шаардлагатай.

### Vercel дээрх хувилбарт агент, watchdog, өгөгдлийн сан хэрхэн ажилладаг вэ?

`server.py:126-150` Vercel-ийн ажиллах хавтас `/tmp/secmon` хэвээр боловч өгөгдлийн санг тэнд хадгалахгүй. `DATABASE_URL` PostgreSQL URI-г заавал тохируулахыг `secmon/models.py:357-399` хэрэгжүүлсэн; холбоосгүй бол апп тодорхой алдаагаар эхлэхгүй. Flask `SECMON_SECRET_KEY` болон `SECMON_AGENT_TOKEN` мөн Vercel environment-д тогтвортой утгатай байх ёстой (`server.py:181-187`, `secmon/certs.py:77-102`). `agent.py` тусдаа CLI процесс (`agent.py:432-470`) бөгөөд Vercel Flask instance watchdog эхлүүлэхгүй. Серверless UI SSE-ийн оронд polling metadata ашигладаг (`templates/base.html:7`). Хяналтын файлууд, quarantine, log, тайлангийн бодит файлууд Vercel-ийн түр filesystem-д хэвээр байна; PostgreSQL зөвхөн системийн мөрүүдийг хадгална.

## 4. Туршилт

### `python -m pytest -v`-ийн бүтэн гаралт
Доорх нь persistence өөрчлөлтөөс өмнө `python -m pytest -v` ажиллуулахад авсан гаралт. Энэ persistence өөрчлөлтийн дараа тест ажиллуулаагүй.

Командыг төслийн хавтсанд ажиллуулав. Эхний sandbox доторх оролдлогод Windows түр хавтасны access-denied гарсан; яг ижил командыг түр хавтасны эрхтэй орчинд дахин ажиллуулахад доорх 10 тест бүгд амжилттай дууссан.

```text
============================= test session starts =============================
platform win32 -- Python 3.13.1, pytest-9.0.3, pluggy-1.6.0 -- C:\Python313\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Dell\Downloads\Biy_Daalt\secure_file_monitor
plugins: anyio-4.11.0
collecting ... collected 10 items

tests/test_secmon.py::test_password_hashing_and_policy PASSED            [ 10%]
tests/test_secmon.py::test_path_traversal_and_magic_bytes PASSED         [ 20%]
tests/test_secmon.py::test_tls_certificate_generation PASSED             [ 30%]
tests/test_secmon.py::test_risk_engine_rules PASSED                      [ 40%]
tests/test_secmon.py::test_rbac_and_lockout PASSED                       [ 50%]
tests/test_secmon.py::test_file_lifecycle_quarantine_reports_and_audit_chain PASSED [ 60%]
tests/test_secmon.py::test_agent_auth_and_live_watchdog_integration PASSED [ 70%]
tests/test_secmon.py::test_ui_templates_rules_users_and_https_agent_tls PASSED [ 80%]
tests/test_secmon.py::test_docx_and_binary_readonly_preview PASSED       [ 90%]
tests/test_secmon.py::test_top_level_flask_app_entrypoint_for_vercel PASSED [100%]

============================= 10 passed in 8.65s =============================
```

### Түр орчин дахь сервер + агентын бодит туршилт

Flask серверийг түр SQLite өгөгдлийн сантай, HTTP localhost дээр асааж, тусдаа `PollingObserver` Watchdog агент холбов. Түр `watched/report_trial.txt` файл үүсгэж, агуулгыг өөрчилж, дараа нь устгахад API-аар дамжсан гурван үйл явдал бүгд бүртгэгдэв (`agent.py:394-421`, `server.py:1202-1246`).

| Туршсан үйлдэл | Бүртгэгдсэн event | Эрсдэл | Оноо |
|---|---|---:|---:|
| Файл нэмэх | `created` | LOW | 10 |
| Файл өөрчлөх | `modified` | LOW | 10 |
| Файл устгах | `deleted` | LOW | 20 |

Эдгээр оноо/түвшин нь түр туршилтын бодит DB бичлэгээс уншсан үр дүн. Ажиллах орчин `bcrypt` package-ийг импортолж чадаагүй тул сервер эхлэх үед `hashlib.scrypt fallback` хэрэглэж байгаагаа логлосон; production requirements-д `bcrypt` зарлагдсан (`requirements.txt:8`, `secmon/security.py:70-79`).

## 5. Кодод харагдсан хязгаарлалт ба эрсдэл

1. Agent-ын HMAC шалгалт token/signature-г баталгаажуулдаг ч request timestamp хуучирсан эсэхийг шалгах код **БАЙХГҮЙ** (`secmon/security.py:217-242`). Иймээс replay хамгаалалт харагдахгүй.
2. Анхны нууц үгийг хэрэглэгч заавал солих schema/flow **БАЙХГҮЙ** (`secmon/models.py:33-46`, `server.py:340-375`); админ хэрэглэгчийн засварын API-аар нууц үг сольж чадна (`server.py:1986-2010`). Утгыг ил гаргахгүйгээр deployment-ийн environment тохиргоог шалгах хэрэгтэй.
3. `config.json:27`-д agent TLS certificate verification анхдагчаар унтраалттай. `agent.py:151-169`, `201-220` энэ тохиргоог requests-ийн `verify` параметрт дамжуулдаг.
4. Ажлын бус цагийн дүрэм хоёр тохиргоогоор хоёулангаар нь унтраалттай: `config.json:48`, `secmon/models.py:348-352`, `secmon/risk_engine.py:276-285`. Идэвхжүүлэхгүй бол ажлын бус цагийн үйл явдлаар alert гарахгүй.
5. Vercel дээр `DATABASE_URL` болон хоёр тогтвортой secret environment variable-ийг Vercel төслийн тохиргоонд нэмэх шаардлагатай (`server.py:181-187`, `secmon/certs.py:77-102`, `secmon/models.py:357-399`). Хяналтын хавтас, quarantine, log, тайлангийн файлууд `/tmp/secmon` дотор байдаг (`server.py:126-150`) тул object storage холбоогүй үед эдгээр бодит файлын агуулга байнгын хадгалалтгүй.
6. Vercel Flask entrypoint нь агентын процессыг эхлүүлэхгүй (`app.py:1-8`, `agent.py:432-470`). Хяналт хийх watched directory байгаа төхөөрөмж дээр агент тусдаа ажиллах ёстой.
7. Энэ ажлын Python орчинд bcrypt суулгагдаагүй тул fallback хэрэглэгдсэн. `requirements.txt` bcrypt заасан ч тухайн орчны бодит package суулгалтыг тусад нь баталгаажуулах хэрэгтэй.
8. Audit chain-ийн verify нь database дахь мөрүүдийг хооронд нь шалгадаг (`server.py:304-329`); гинжний төгсгөлийн hash-ийг тусдаа immutable/external storage-д anchor хийдэг код **БАЙХГҮЙ**.
9. `flag_off_hours` false болон access burst-ийн тоолол процессын санах ойд хадгалагдана (`config.json:44-48`, `secmon/risk_engine.py:42-88`). Олон тусгаарлагдсан Vercel function instance-д burst тоолол instance хооронд нэгдсэн хадгалалтгүй.
10. Бүртгэлийн audit log нь SQLite болон application log-д бичигддэг ч report generation зөвхөн сүүлийн 2,000 audit/event мөрийг сонгодог (`secmon/reporting.py:32-40`); бүх түүхийн архив гэж ойлгож болохгүй.
