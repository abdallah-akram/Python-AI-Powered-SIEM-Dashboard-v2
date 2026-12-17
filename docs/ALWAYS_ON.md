# تشغيل الداشبورد على طول (Always-On)

الهدف: الداشبورد يفضل شغال لوحده، يرجع بعد إعادة التشغيل أو أي عطل،
من غير ما تشغّل ملف بايثون كل مرة.

قواعد ثابتة في كل الطرق:

- بورت الداشبورد `5000` **مش بيتنشر على النت أبداً**. اللي بيتنشر هو
  `80/443` بس عن طريق بروكسي HTTPS (Caddy) لما الدومين يجهز.
- `LAB_MODE=0` في أي تشغيل حقيقي. وضع المختبر للعرض الجامعي بس.
- الأسرار في ملف `.env` على الجهاز نفسه، مش في Git ومش في الشات.
  اعمل ملف `.env` بنفسك على الجهاز (مفيش ملف مثال في الريبو)
  وحط `SIEM_SECRET_KEY` بقيمة عشوائية، و`SIEM_DOMAIN` لما الدومين
  يجهز، و`SIEM_COOKIE_SECURE=1` مع HTTPS بس:

  ```bash
  python -c "import secrets; print(secrets.token_hex(32))"
  ```

- أول حساب Admin بتعمله بنفسك من صفحة `/setup` أول ما تفتح
  الداشبورد ومفيش أي مستخدم. مفيش حساب أو كلمة سر افتراضية، والصفحة
  بتتعطل نهائياً بعد أول حساب. كملها فوراً عبر HTTPS أو نفق SSH.
  بديل CLI: `docker compose exec dashboard python -m siem_dashboard.cli create-user --username <name> --role Admin`
  مع كلمة السر في متغير `SIEM_NEW_USER_PASSWORD` في بيئة الأمر فقط.
  تغيير اليوزر والباسورد بعد كده من Account settings، وإدارة
  المستخدمين من Users للأدمن.

## الطريقة أ — الموصى بها: سيرفر صغير + Docker

تنفع على VPS صغير أو خادم سحابي. الداشبورد بيشتغل بـ gunicorn (خادم
إنتاج حقيقي، مش خادم Flask التجريبي) ويرجع لوحده بعد أي إعادة تشغيل.

```bash
# على السيرفر، مرة واحدة:
git clone <رابط الريبو> siem-dashboard
cd siem-dashboard
# اعمل .env بنفسك: SIEM_SECRET_KEY عشوائي (وSIEM_DOMAIN لما يجهز)
docker compose up -d --build
docker compose ps           # الحالة
curl http://127.0.0.1:5000/health
docker compose logs -f dashboard
```

- قاعدة البيانات والنسخ الاحتياطي والنموذج عايشين في volume اسمه
  `siem-data` مربوط على `/data`، فبيفضلوا موجودين بعد تحديث الصورة.
  التفاصيل وخطوات منصات الاستضافة: `docs/PERSISTENCE_AR.md`.
- تحديث: `git pull && docker compose up -d --build`
- إيقاف: `docker compose down` (البيانات بتفضل في الـ volume).
  **ما تستخدمش `docker compose down -v`** — دي بتمسح الـ volume
  والبيانات معاه.
- نسخ احتياطي (بيروح لـ `/data/backups/` باسم فيه التاريخ):

  ```bash
  docker compose exec dashboard python -m siem_dashboard.cli backup
  ```

### HTTPS بالدومين (اختياري، لما الدومين يجهز)

1. وجّه DNS الدومين لعنوان السيرفر.
2. حط `SIEM_DOMAIN=اسم-الدومين` و`SIEM_COOKIE_SECURE=1` في `.env`.
3. شغّل: `docker compose --profile https up -d`
4. الجدار الناري يفتح `80/443` بس (و`22` للإدارة بمفتاح SSH).
   بورت `5000` يفضل مقفول من بره.

Caddy بيجيب شهادة HTTPS لوحده. قبل ما الدومين وDNS يجهزوا، ما تفعّلش
البروفايل ده، وادخل على الداشبورد من السيرفر نفسه أو نفق SSH:

```bash
ssh -L 5000:127.0.0.1:5000 user@server
# بعدين افتح http://127.0.0.1:5000 على جهازك
```

## الطريقة ب — جهاز ويندوز المحلي

الداشبورد بيشتغل مع تسجيل الدخول ويرجع لوحده لو وقع، عن طريق
Task Scheduler. الخادم هنا waitress لأن gunicorn مش بيشتغل على ويندوز.

```powershell
cd <مجلد المشروع>
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
# اعمل .env بنفسك: SIEM_SECRET_KEY عشوائي وخلي LAB_MODE=0
powershell -ExecutionPolicy Bypass -File deploy\windows\install-task.ps1
```

- تحقق: افتح `http://127.0.0.1:5000/health`
- إيقاف وإلغاء: `powershell -ExecutionPolicy Bypass -File deploy\windows\uninstall-task.ps1`
- بديل: NSSM يقدر يشغّل نفس الأمر كخدمة ويندوز حقيقية لو عايزه يشتغل
  قبل تسجيل الدخول: الأمر هو `.venv\Scripts\python.exe scripts\run_dashboard.py`
  ومجلد الشغل هو مجلد المشروع. نزّل NSSM من موقعه الرسمي بس.

ملحوظة: طول ما الجهاز مقفول أو نايم، الداشبورد واقف. عشان مراقبة
حقيقية على طول، الطريقة أ هي الصح.

## الطريقة ج — لينكس من غير Docker (systemd)

```bash
sudo useradd --system --home /opt/siem-dashboard siem
sudo mkdir -p /opt/siem-dashboard /var/lib/siem-dashboard/models
# انسخ المشروع إلى /opt/siem-dashboard واعمل .venv و.env هناك
sudo cp deploy/siem-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now siem-dashboard
systemctl status siem-dashboard
curl http://127.0.0.1:5000/health
journalctl -u siem-dashboard -f
```

الخدمة بترجع لوحدها (`Restart=always`) ومقيدة بصلاحيات قليلة،
والبيانات في `/var/lib/siem-dashboard`.

## التحقق اليومي

| السؤال | الأمر |
|---|---|
| شغال؟ | `curl http://127.0.0.1:5000/health` ويرجع `{"status":"ok"}` |
| اللوجز؟ | `docker compose logs -f` أو `journalctl -u siem-dashboard -f` |
| تحديث؟ | `git pull && docker compose up -d --build` |
| نسخ احتياطي؟ | أمر `backup` اللي فوق، وانسخ الملف بره السيرفر دورياً |

## قرارات تشغيل لسه مفتوحة

مكان الاستضافة (VPS ولا سحابة)، والدومين، ومين يدير السيرفر. الحزمة دي
جاهزة للتشغيل، بس مفيش حاجة اتنشرت ولا اتصرف عليها لحد ما يتأكد القرار.
