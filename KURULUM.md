# DomainGuard Full – Güçlü Versiyon Kurulum

VirusTotal + Google Safe Browsing + Spamhaus + Wayback + WHOIS

---

## 1. API Key’lerini Al

| Servis                  | Link                                      | Ücretsiz Limit     |
|-------------------------|-------------------------------------------|--------------------|
| WhoisXML API            | https://whois.whoisxmlapi.com             | 500 istek          |
| Google Safe Browsing    | Google Cloud Console → Safe Browsing API  | Günlük kota        |
| VirusTotal              | https://www.virustotal.com → Profil       | 500 istek/gün      |

---

## 2. Vercel’e Yükle (Ücretsiz Link)

### Yöntem A – Sürükle Bırak (En Kolay)

1. https://vercel.com adresine git ve ücretsiz hesap aç
2. **Add New…** → **Project**
3. Bu `DomainGuardFull` klasörünü GitHub’a yükle **veya** Vercel CLI kullan

### Yöntem B – Vercel CLI (Önerilen)

Bilgisayarında terminal aç:

```bash
# 1. Vercel CLI kur
npm i -g vercel

# 2. Bu klasöre gir
cd DomainGuardFull

# 3. Giriş yap
vercel login

# 4. Projeyi yükle
vercel
```

İlk seferde sorulara Enter diye geçebilirsin.

### 3. Environment Variables (API Key’ler)

Vercel dashboard’a gir → projen → **Settings** → **Environment Variables**

Şu üç değişkeni ekle:

```
WHOIS_XML_API_KEY = senin_whoisxml_keyin
GOOGLE_SAFE_BROWSING_KEY = senin_google_keyin
VIRUSTOTAL_API_KEY = senin_virustotal_keyin
```

Kaydettikten sonra **Redeploy** yap.

### 4. Link’in Hazır

Vercel sana bir link verecek:
`https://domain-guard-xxxx.vercel.app`

Artık herkes bu linke girip domain tarayabilir.

---

## Önemli Notlar

- API key’ler sadece sunucu tarafında (Vercel Function) çalışır, tarayıcıda görünmez.
- VirusTotal ücretsiz planı günde 500 istek ile sınırlıdır.
- Spamhaus tam resmi API key olmadan sınırlı çalışır (VT sinyali ile desteklenir).

Başarılar!
