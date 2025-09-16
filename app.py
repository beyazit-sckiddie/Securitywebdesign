#!/usr/bin/env python3
# Siber Güvenlik Denetleyicisi Web Uygulaması
# Beyazıt tarafından yapıldı

from flask import Flask, render_template, request, jsonify, session
from flask_cors import CORS
import os
import sys
import hashlib
import datetime
import requests
import string
import random
import re
import time
import json
import math
from collections import defaultdict
from dotenv import load_dotenv
import secrets

# .env dosyasını yükle
load_dotenv()

# Flask uygulamasını oluştur
app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
CORS(app)

# Sabitler
SAVED_PASSWORDS_FILE = "kaydedilen_sifreler.txt"
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
HIBP_EMAIL_API_URL = "https://haveibeenpwned.com/api/v3/"
HIBP_API_KEY = os.getenv('HIBP_API_KEY', '')
CACHE_FILE = "hibp_cache.json"
RATE_LIMIT_DELAY = 1.5

# Global cache ve rate limit değişkenleri
hibp_cache = {}
last_api_call = 0
common_passwords = set()

def load_cache():
    """HIBP cache'ini dosyadan yükle"""
    global hibp_cache
    try:
        if os.path.exists(CACHE_FILE):
            with open(CACHE_FILE, 'r', encoding='utf-8') as f:
                hibp_cache = json.load(f)
    except Exception:
        hibp_cache = {}

def save_cache():
    """HIBP cache'ini dosyaya kaydet"""
    try:
        with open(CACHE_FILE, 'w', encoding='utf-8') as f:
            json.dump(hibp_cache, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def load_common_passwords():
    """Yaygın şifreleri yükle (offline mod için) Önerilmez"""
    global common_passwords
    common_list = [
        "123456", "password", "123456789", "12345678", "12345", "1234567", "1234567890",
        "qwerty", "abc123", "111111", "123123", "admin", "letmein", "welcome", "monkey",
        "1234", "dragon", "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
        "jordan", "harley", "robert", "matthew", "daniel", "andrew", "joshua", "anthony",
        "william", "david", "charles", "thomas", "christopher", "joseph", "michael", "john",
        "password1", "123qwe", "1q2w3e4r", "1qaz2wsx", "qwertyuiop", "asdfghjkl", "zxcvbnm",
        "password123", "admin123", "root", "toor", "pass", "test", "guest", "user", "demo",
        "sample", "example", "default", "changeme", "temp", "temporary", "login", "deneme"
    ]
    common_passwords = set(common_list)

def rate_limit_check():
    """Rate limit kontrolü yap"""
    global last_api_call
    current_time = time.time()
    time_since_last_call = current_time - last_api_call
    
    if time_since_last_call < RATE_LIMIT_DELAY:
        sleep_time = RATE_LIMIT_DELAY - time_since_last_call
        time.sleep(sleep_time)
    
    last_api_call = time.time()

def calculate_entropy(password):
    """Şifrenin entropy'sini hesapla"""
    if not password:
        return 0
    
    char_counts = defaultdict(int)
    for char in password:
        char_counts[char] += 1
    
    length = len(password)
    entropy = 0
    for count in char_counts.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy * length

def check_common_patterns(password):
    """Yaygın şifre kalıplarını kontrol et"""
    patterns = {
        'sequential_numbers': r'(012|123|234|345|456|567|678|789|890)',
        'sequential_letters': r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)',
        'keyboard_patterns': r'(qwe|wer|ert|rty|tyu|yui|uio|iop|asd|sdf|dfg|fgh|ghj|hjk|jkl|zxc|xcv|cvb|vbn|bnm)',
        'repeated_chars': r'(.)\1{2,}',
        'common_substitutions': r'(@|4|3|1|0|5|7)',
    }
    
    found_patterns = []
    for pattern_name, pattern in patterns.items():
        if re.search(pattern, password.lower()):
            found_patterns.append(pattern_name)
    
    return found_patterns

def advanced_password_strength(password):
    """Gelişmiş şifre güçlülük analizi"""
    if not password:
        return 0, [], []
    
    score = 0
    strengths = []
    improvements = []
    
    # Uzunluk kontrolü
    length = len(password)
    if length >= 12:
        score += 25
        strengths.append(f"Mükemmel uzunluk ({length} karakter)")
    elif length >= 8:
        score += 15
        strengths.append(f"İyi uzunluk ({length} karakter)")
    elif length >= 6:
        score += 8
        improvements.append("Şifre uzunluğunu en az 8 karaktere çıkarın")
    else:
        improvements.append("Şifre çok kısa! En az 8 karakter kullanın")
    
    # Karakter çeşitliliği
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
    
    char_variety = sum([has_lower, has_upper, has_digit, has_special])
    variety_score = char_variety * 7.5
    score += variety_score
    
    if char_variety == 4:
        strengths.append("Mükemmel karakter çeşitliliği")
    elif char_variety == 3:
        strengths.append("İyi karakter çeşitliliği")
    else:
        if not has_lower:
            improvements.append("Küçük harf ekleyin")
        if not has_upper:
            improvements.append("Büyük harf ekleyin")
        if not has_digit:
            improvements.append("Sayı ekleyin")
        if not has_special:
            improvements.append("Özel karakter ekleyin (!@#$%^&* vb.)")
    
    # Entropy kontrolü
    entropy = calculate_entropy(password)
    if entropy >= 60:
        score += 20
        strengths.append(f"Yüksek entropy ({entropy:.1f})")
    elif entropy >= 40:
        score += 15
        strengths.append(f"İyi entropy ({entropy:.1f})")
    elif entropy >= 20:
        score += 8
        improvements.append("Daha fazla karakter çeşitliliği ekleyin")
    else:
        improvements.append("Şifre çok öngörülebilir, daha karmaşık yapın")
    
    # Yaygın kalıpları kontrol et
    patterns = check_common_patterns(password)
    pattern_penalty = len(patterns) * 3
    score -= pattern_penalty
    
    if patterns:
        improvements.append(f"Yaygın kalıplardan kaçının: {', '.join(patterns)}")
    else:
        strengths.append("Yaygın kalıp bulunmadı")
    
    # Yaygın şifre kontrolü
    if password.lower() in common_passwords:
        score -= 20
        improvements.append("Bu şifre çok yaygın! Benzersiz bir şifre seçin")
    else:
        strengths.append("Yaygın şifreler listesinde değil")
    
    # Tekrar eden karakter kontrolü
    unique_chars = len(set(password))
    repetition_ratio = unique_chars / length if length > 0 else 0
    
    if repetition_ratio >= 0.8:
        score += 5
        strengths.append("Az tekrar eden karakter")
    elif repetition_ratio < 0.5:
        score -= 5
        improvements.append("Çok fazla tekrar eden karakter var")
    
    score = max(0, min(100, score))
    return score, strengths, improvements

def check_password_breach(password):
    """Şifrenin sızdırılıp sızdırılmadığını kontrol et"""
    if not password:
        return False, 0, "Şifre boş"
    
    # Offline kontrolü
    if password.lower() in common_passwords:
        return True, -1, "Bu şifre çok yaygın bir şifre!"
    
    # SHA-1 hash oluştur
    sha1_hash = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]
    
    # Cache kontrolü
    if prefix in hibp_cache:
        cached_data = hibp_cache[prefix]
        for hash_suffix, count in cached_data.items():
            if hash_suffix == suffix:
                return True, int(count), f"Bu şifre {count} veri ihlalinde bulundu! (Cache)"
        return False, 0, "Bu şifre bilinen hiçbir veri ihlalinde bulunamadı. (Cache)"
    
    try:
        rate_limit_check()
        response = requests.get(HIBP_API_URL + prefix, timeout=10)
        
        if response.status_code == 200:
            cache_data = {}
            hashes = (line.split(':') for line in response.text.splitlines())
            
            found = False
            breach_count = 0
            
            for hash_suffix, count in hashes:
                cache_data[hash_suffix] = count
                if hash_suffix == suffix:
                    found = True
                    breach_count = int(count)
            
            hibp_cache[prefix] = cache_data
            save_cache()
            
            if found:
                return True, breach_count, f"Bu şifre {breach_count} veri ihlalinde bulundu!"
            else:
                return False, 0, "Bu şifre bilinen hiçbir veri ihlalinde bulunamadı."
        
        elif response.status_code == 429:
            return False, -2, "Rate limit aşıldı. Lütfen daha sonra tekrar deneyin."
        else:
            return False, -3, f"API hatası: {response.status_code}"
            
    except requests.exceptions.Timeout:
        return False, -4, "API zaman aşımı. İnternet bağlantınızı kontrol edin."
    except Exception as e:
        return False, -5, f"Genel hata: {str(e)}"

# Ana sayfa
@app.route('/')
def index():
    return render_template('index.html')

# Şifre oluşturucu API
@app.route('/api/generate-password', methods=['POST'])
def generate_password():
    try:
        data = request.get_json()
        length = int(data.get('length', 12))
        use_lowercase = data.get('lowercase', True)
        use_uppercase = data.get('uppercase', True)
        use_numbers = data.get('numbers', True)
        use_symbols = data.get('symbols', True)
        
        if not (8 <= length <= 64):
            return jsonify({'error': 'Şifre uzunluğu 8 ile 64 arasında olmalıdır'}), 400
        
        if not any([use_lowercase, use_uppercase, use_numbers, use_symbols]):
            return jsonify({'error': 'En az bir karakter türü seçilmelidir'}), 400
        
        char_pool = ''
        if use_lowercase:
            char_pool += string.ascii_lowercase
        if use_uppercase:
            char_pool += string.ascii_uppercase
        if use_numbers:
            char_pool += string.digits
        if use_symbols:
            char_pool += string.punctuation
        
        password = ''.join(random.choice(char_pool) for _ in range(length))
        
        return jsonify({
            'password': password,
            'length': len(password)
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Şifre güçlülük kontrolü API
@app.route('/api/check-strength', methods=['POST'])
def check_strength():
    try:
        data = request.get_json()
        password = data.get('password', '')
        
        if not password:
            return jsonify({'error': 'Şifre boş olamaz'}), 400
        
        score, strengths, improvements = advanced_password_strength(password)
        is_breached, breach_count, breach_message = check_password_breach(password)
        
        # İhlal durumuna göre puanı ayarla
        if is_breached:
            if breach_count == -1:
                score = max(0, score - 30)
                strength_level = "Çok Zayıf (Yaygın Şifre)"
            elif breach_count > 0:
                score = max(0, score - 40)
                strength_level = "Çok Zayıf (Sızdırılmış)"
        else:
            if score >= 80:
                strength_level = "Çok Güçlü"
            elif score >= 60:
                strength_level = "Güçlü"
            elif score >= 40:
                strength_level = "Orta"
            elif score >= 20:
                strength_level = "Zayıf"
            else:
                strength_level = "Çok Zayıf"
        
        entropy = calculate_entropy(password)
        
        return jsonify({
            'score': score,
            'strength_level': strength_level,
            'entropy': round(entropy, 1),
            'length': len(password),
            'strengths': strengths,
            'improvements': improvements,
            'is_breached': is_breached,
            'breach_count': breach_count,
            'breach_message': breach_message
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Hash hesaplayıcı API
@app.route('/api/calculate-hash', methods=['POST'])
def calculate_hash():
    try:
        data = request.get_json()
        text = data.get('text', '')
        
        if not text:
            return jsonify({'error': 'Metin boş olamaz'}), 400
        
        md5_hash = hashlib.md5(text.encode()).hexdigest()
        sha1_hash = hashlib.sha1(text.encode()).hexdigest()
        sha256_hash = hashlib.sha256(text.encode()).hexdigest()
        sha512_hash = hashlib.sha512(text.encode()).hexdigest()
        
        return jsonify({
            'md5': md5_hash,
            'sha1': sha1_hash,
            'sha256': sha256_hash,
            'sha512': sha512_hash
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Şifre kaydetme API
@app.route('/api/save-password', methods=['POST'])
def save_password():
    try:
        data = request.get_json()
        website = data.get('website', '')
        username = data.get('username', '')
        password = data.get('password', '')
        
        if not all([website, username, password]):
            return jsonify({'error': 'Tüm alanlar doldurulmalıdır'}), 400
        
        date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        with open(SAVED_PASSWORDS_FILE, 'a', encoding='utf-8') as file:
            file.write(f"{website},{username},{password},{date}\n")
        
        return jsonify({'message': 'Şifre başarıyla kaydedildi'})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Kaydedilmiş şifreleri listeleme API
@app.route('/api/list-passwords', methods=['GET'])
def list_passwords():
    try:
        if not os.path.exists(SAVED_PASSWORDS_FILE):
            return jsonify({'passwords': []})
        
        passwords = []
        with open(SAVED_PASSWORDS_FILE, 'r', encoding='utf-8') as file:
            for i, line in enumerate(file.readlines(), 1):
                try:
                    website, username, password, date = line.strip().split(',', 3)
                    passwords.append({
                        'id': i,
                        'website': website,
                        'username': username,
                        'password': password,
                        'date': date
                    })
                except ValueError:
                    continue
        
        return jsonify({'passwords': passwords})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# E-posta ihlal kontrolü API
@app.route('/api/check-email-breach', methods=['POST'])
def check_email_breach():
    try:
        data = request.get_json()
        email = data.get('email', '')
        
        if not email:
            return jsonify({'error': 'E-posta adresi boş olamaz'}), 400
        
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            return jsonify({'error': 'Geçersiz e-posta formatı'}), 400
        
        if not HIBP_API_KEY:
            return jsonify({'error': 'HIBP API key bulunamadı'}), 500
        
        headers = {
            'hibp-api-key': HIBP_API_KEY,
            'User-Agent': 'CyberSecurityChecker-MadeByBeyazit'
        }
        
        # İhlal kontrolü
        breach_url = f"{HIBP_EMAIL_API_URL}breachedaccount/{email}"
        breach_response = requests.get(breach_url, headers=headers, timeout=10)
        
        time.sleep(2)  # Rate limit
        
        # Paste kontrolü
        paste_url = f"{HIBP_EMAIL_API_URL}pasteaccount/{email}"
        paste_response = requests.get(paste_url, headers=headers, timeout=10)
        
        result = {
            'breaches': [],
            'pastes': [],
            'breach_count': 0,
            'paste_count': 0
        }
        
        if breach_response.status_code == 200:
            breaches = breach_response.json()
            result['breach_count'] = len(breaches)
            result['breaches'] = [{
                'name': breach.get('Name', 'Bilinmeyen'),
                'date': breach.get('BreachDate', 'Bilinmeyen tarih'),
                'description': breach.get('Description', 'Açıklama mevcut değil')[:200],
                'data_classes': breach.get('DataClasses', [])
            } for breach in breaches]
        
        if paste_response.status_code == 200:
            pastes = paste_response.json()
            result['paste_count'] = len(pastes)
            result['pastes'] = [{
                'source': paste.get('Source', 'Bilinmeyen kaynak'),
                'date': paste.get('Date', 'Bilinmeyen tarih'),
                'title': paste.get('Title', '')
            } for paste in pastes]
        
        return jsonify(result)
    
    except requests.exceptions.Timeout:
        return jsonify({'error': 'API zaman aşımı'}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    # Cache ve yaygın şifreleri yükle
    load_cache()
    load_common_passwords()
    
    # Production için port ayarı
    port = int(os.environ.get('PORT', 5000))
    debug_mode = os.environ.get('FLASK_ENV') == 'development'
    
    # Flask uygulamasını çalıştır
    app.run(debug=debug_mode, host='0.0.0.0', port=port)