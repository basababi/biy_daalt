# SecFileGuard — Системийн Файл Менежмент ба Аюулгүй Байдлын Хяналтын Веб Систем

Компьютерийн систем дэх файл, хавтасны үйл ажиллагааг (үүсгэх, өөрчлөх, устгах, зөөх) бодит цаг хугацаанд хянах, криптограф SHA-256 бүрэн бүтэн байдлыг баталгаажуулах, эрсдэл илрүүлэх, RBAC эрхийн удирдлагатай веб хяналтын самбар (SOC Dashboard) болон тайлан гаргах **Клиент–Сервер** систем.

## 1. Гол боломжууд

1. **Бодит цагийн файл хяналт (`agent.py`)**:
   - `watchdog` сан ашиглан дэд хавтаснуудыг рекурсив (`recursive=True`) хянана.
   - Үйлдлийн систем болон Docker орчноос хамааран native backend (`ReadDirectoryChangesW`, `inotify`, `FSEvents`) эсвэл `PollingObserver`-ийг автоматаар сонгоно (`observer_mode: "auto"`).
   - `queue.Queue` + тусдаа worker thread, debounce шүүлт, мөн сервер тасарсан үед локал **offline store-and-forward buffer** (`logs/agent_buffer.jsonl`) ашиглана.
2. **Аюулгүй байдлын хамгаалалт (`secmon/security.py`, `secmon/certs.py`)**:
   - **HTTPS / TLS**: Анх асах үед өөрийн гарын үсэгтэй X.509 сертификат (`certs/server.crt`, `certs/server.key`) автоматаар үүсгэж шифрлэгдсэн холболт тогтооно.
   - **RBAC (Role-Based Access Control)**: `admin`, `analyst`, `viewer` гэсэн 3 түвшний эрхтэй, бүх API ба веб хуудсанд серверийн талд эрх шалгана.
   - **Password Hashing (`bcrypt`) & Brute-Force хамгаалалт**: Хүчтэй нууц үгийн шаардлага, 5 удаа буруу оролдлого хийвэл бүртгэлийг түр түгжиж сэрэмжлүүлэг үүсгэнэ.
   - **Tamper-Evident Audit Log**: Аудит бүртгэл бүр өмнөх бичлэгийн `SHA-256` хэштэй холбогдсон (`prev_hash` → `entry_hash`), UI дээрээс бүрэн бүтэн байдлыг нэг товшилтоор шалгана.
   - **Path Traversal хамгаалалт ба Agent HMAC**: Хяналтын хавтаснаас гадуур хандах бүх оролдлогыг зогсоож `CRITICAL` сэрэмжлүүлэг үүсгэнэ; агент ба серверийн хоорондын хүсэлтийг `X-Agent-Token` + `HMAC-SHA256` гарын үсгээр баталгаажуулна.
3. **Эрсдэл илрүүлэх хөдөлгүүр (`secmon/risk_engine.py`)**:
   - Батлагдсан `SHA-256` baseline өөрчлөлт / устгалт (`CRITICAL`)
   - Magic-byte хуурамч өргөтгөл илрүүлэлт (`MZ`, `ELF`, `#!` дотор нь нуугдсан `.txt`/`.png` зэрэг) (`CRITICAL`)
   - Давхар өргөтгөл (ж.нь `report.pdf.exe`) (`CRITICAL`)
   - Богино хугацааны масс өөрчлөлт / Ransomware burst илрүүлэлт (`CRITICAL`)
   - Аюултай өргөтгөл (`.exe`, `.ps1`, `.bat`, `.sh` г.м) ба эмзэг файлын нэр (`.env`, `password`, `.key`) (`HIGH`)
   - Allowlist зөрчил, хэт том файл, ажлын бус цагийн үйл ажиллагаа (`MEDIUM`)
4. **Веб самбар ба Тайлан (`server.py`, `secmon/reporting.py`)**:
   - Server-Sent Events (`/api/stream`) ашигласан бодит цагийн шинэчлэлт, Canvas график, Quarantine Vault (тусгаарлах/сэргээх), File Explorer, `pandas` ашигласан `.xlsx`, `.csv`, `.html` тайлан экспорт.

## 2. Төслийн бүтэц

```text
secure_file_monitor/
├── server.py               # Flask HTTPS сервер, REST API, SSE stream, RBAC
├── agent.py                # Watchdog хяналтын агент (queue, debounce, offline buffer)
├── config.json             # Систем болон эрсдэл илрүүлэх тохиргоо
├── database.db             # SQLite өгөгдлийн сан (локалд автоматаар үүснэ)
├── requirements.txt        # Python сангууд
├── Dockerfile              # Олон архитектурт (amd64/arm64) non-root контейнер
├── compose.yaml            # Server + Agent тусгаарлагдсан Docker Compose орчин
├── secmon/
│   ├── __init__.py         # Тохиргоо ачаалагч
│   ├── certs.py            # TLS X.509 сертификат ба runtime нууц үүсгэгч
│   ├── models.py           # SQLAlchemy ORM загварууд
│   ├── risk_engine.py      # Аюулгүй байдлын эрсдэл үнэлгээний хөдөлгүүр
│   ├── reporting.py        # Pandas тайлан экспорт (xlsx, csv, html)
│   └── security.py         # bcrypt, RBAC, path guard, SHA-256, magic bytes, audit chain
├── templates/              # HTML загварууд
├── static/                 # Offline CSS, JS, Canvas графикууд
├── watched/                # Хянагдаж буй туршилтын хавтас
├── quarantine/             # Тусгаарлагдсан файлууд
├── logs/                   # Систем, агент, аудитын лог файлууд
├── reports/                # Үүсгэсэн тайлангууд
├── docs/                   # Бие даалтын тайлан (REPORT.md, Biy_Daalt_Tailan.docx)
└── tests/                  # Pytest автомат тестүүд
```

## 3. Анхны нэвтрэх эрхүүд (Лабораторийн өгөгдөл)

Анх удаа систем асах үед доорх 3 төрлийн эрхтэй хэрэглэгч автоматаар үүснэ (`.env` файлаар өөрчилж болно):

| Хэрэглэгчийн нэр | Нууц үг | Эрх (Role) | Зориулалт |
|---|---|---|---|
| `admin` | `1234` | `admin` | Бүрэн удирдлага (хэрэглэгч, дүрэм, файл, тайлан) |
| `analyst` | `1234` | `analyst` | Хяналт, сэрэмжлүүлэг шийдвэрлэх, тусгаарлах, тайлан |
| `viewer` | `1234` | `viewer` | Зөвхөн харах, аудит гинж шалгах |

## 4. Docker ашиглан ажиллуулах (Ямар ч төхөөрөмж дээр)

Windows, macOS (Intel / Apple Silicon ARM64), Linux бүх орчинд ижил ажиллана:

```bash
# 1. Төслийн хавтас руу орох
cd secure_file_monitor

# 2. (Заавал биш) .env файл үүсгэж нууц үг, портыг тохируулах
cp .env.example .env

# 3. Контейнеруудыг бүтээж асаах
docker compose up --build -d

# 4. Статус шалгах
docker compose ps
```

Дараа нь браузер дээр **`https://127.0.0.1:8443`** хаягаар нэвтэрнэ (өөрийн гарын үсэгтэй сертификат тул анх удаа браузер дээр *"Proceed to localhost"* сонгоно).

Туршилтын даалгавар хийхдээ хост компьютер дээрх `./watched/` хавтас дотор файл үүсгэх, засах, устгах эсвэл веб самбарын **Файл ба Бүрэн бүтэн байдал** цэсээр туршихад веб самбар дээр бодит цагт харагдана.

Зогсоох:
```bash
docker compose down
```

## 5. Локал Python орчинд ажиллуулах

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Терминал 1: Сервер асаах
python server.py

# Терминал 2: Watchdog агент асаах
python agent.py
```

## 6. Автомат тест ажиллуулах

```bash
python -m pytest -v
```

## 7. Vercel дээр байнгын өгөгдөл хадгалах

Vercel-ийн serverless filesystem түр байдаг тул SQLite файлыг `/tmp` дотор хадгалбал хүсэлт өөр function instance-д очих эсвэл шинэ instance асах үед өгөгдөл харагдахгүй болно. Vercel deployment нь одоо PostgreSQL холбоосгүй бол эхлэхгүй; ингэснээр түр SQLite руу чимээгүйгээр шилжиж өгөгдөл алдахгүй.

1. Байнгын PostgreSQL сан үүсгээд холболтын URI-г авна.
2. Vercel төслийн **Settings → Environment Variables** хэсэгт дараах хувьсагчдыг Production болон ашигладаг Preview орчинд нэмнэ:
   - `DATABASE_URL` — PostgreSQL URI.
   - `SECMON_SECRET_KEY` — Flask session-д ашиглах тогтвортой, санамсаргүй нууц утга.
   - `SECMON_AGENT_TOKEN` — агент ба серверт ижил тохируулах нууц утга.
3. Нууц утгыг `python -c "import secrets; print(secrets.token_urlsafe(48))"` командаар тус тусад нь үүсгэнэ. Нууц утгыг repository-д бүү commit хий.
4. Хувьсагчдыг хадгалсны дараа deployment-ийг дахин байршуул.

`DATABASE_URL` нь хэрэглэгч, дүрэм, аудит, сэрэмжлүүлэг болон үйл явдлын өгөгдлийг PostgreSQL-д хадгална. Харин хяналтын хавтас, quarantine, log болон тайлангийн бодит файлууд одоогоор Vercel-ийн түр filesystem-д байна; тэдгээр файлыг байнга хадгалахын тулд тусдаа object storage холболт шаардлагатай.
