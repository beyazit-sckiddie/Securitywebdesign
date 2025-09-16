# Deployment Guide

Bu rehber, Extended Cybersecurity Tools web uygulamasını çeşitli platformlarda nasıl deploy edeceğinizi gösterir.

## 🚀 Hızlı Deployment Seçenekleri

### 1. Render (Önerilen)

**Adımlar:**
1. GitHub'da repository oluşturun ve kodları push edin
2. [Render.com](https://render.com)'da hesap oluşturun
3. "New Web Service" seçin
4. GitHub repository'nizi bağlayın
5. Ayarları yapın:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `python app.py`
   - **Environment:** Python 3
6. Environment Variables ekleyin:
   - `HIBP_API_KEY`: HaveIBeenPwned API anahtarınız
   - `FLASK_ENV`: `production`
7. Deploy edin!

**Avantajları:**
- Ücretsiz SSL sertifikası
- Otomatik deployments
- Kolay kurulum

### 2. Railway

**Adımlar:**
1. [Railway.app](https://railway.app)'da hesap oluşturun
2. "Deploy from GitHub repo" seçin
3. Repository'nizi seçin
4. Environment variables ekleyin:
   - `HIBP_API_KEY`: API anahtarınız
   - `FLASK_ENV`: `production`
   - `PORT`: `$PORT` (Railway otomatik ayarlar)
5. Deploy edin!

### 3. Vercel

**Adımlar:**
1. [Vercel.com](https://vercel.com)'da hesap oluşturun
2. GitHub repository'nizi import edin
3. `vercel.json` dosyası oluşturun:
```json
{
  "version": 2,
  "builds": [
    {
      "src": "app.py",
      "use": "@vercel/python"
    }
  ],
  "routes": [
    {
      "src": "/(.*)",
      "dest": "app.py"
    }
  ]
}
```
4. Environment variables ekleyin
5. Deploy edin!

### 4. Heroku

**Adımlar:**
1. [Heroku.com](https://heroku.com)'da hesap oluşturun
2. Heroku CLI'yi yükleyin
3. Terminal'de:
```bash
heroku create your-app-name
heroku config:set HIBP_API_KEY=your_api_key
heroku config:set FLASK_ENV=production
git push heroku main
```

## 🔧 Gerekli Environment Variables

Tüm platformlarda şu environment variable'ları ayarlayın:

- `HIBP_API_KEY`: HaveIBeenPwned API anahtarınız ([buradan alın](https://haveibeenpwned.com/API/Key))
- `FLASK_ENV`: `production`
- `PORT`: Platform tarafından otomatik ayarlanır (manuel ayarlama gerekmez)

## 📋 Deployment Öncesi Kontrol Listesi

- [ ] `.env` dosyası `.gitignore`'da
- [ ] `requirements.txt` güncel
- [ ] `Procfile` mevcut
- [ ] Production ayarları yapıldı
- [ ] API anahtarları hazır
- [ ] Repository GitHub'da

## 🔒 Güvenlik Notları

- **Asla** `.env` dosyasını commit etmeyin
- API anahtarlarını sadece environment variables olarak saklayın
- Production'da `FLASK_ENV=production` kullanın
- HTTPS kullanın (platformlar otomatik sağlar)

## 🐛 Sorun Giderme

### Yaygın Hatalar:

1. **Port Hatası**: `PORT` environment variable'ını kontrol edin
2. **API Hatası**: `HIBP_API_KEY` doğru ayarlandığından emin olun
3. **Import Hatası**: `requirements.txt`'deki bağımlılıkları kontrol edin

### Log Kontrolü:

**Render:**
```bash
# Dashboard'dan "Logs" sekmesini kontrol edin
```

**Railway:**
```bash
# Project dashboard'dan "Deployments" > "View Logs"
```

**Heroku:**
```bash
heroku logs --tail -a your-app-name
```

## 📞 Destek

Sorun yaşıyorsanız:
1. Logs'ları kontrol edin
2. Environment variables'ları doğrulayın
3. GitHub Issues'da sorun bildirin

---

**Made by Beyazıt** - Kolay deployment için hazırlandı! 🚀