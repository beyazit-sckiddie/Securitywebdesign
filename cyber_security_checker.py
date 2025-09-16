#!/usr/bin/env python3
# Siber Güvenlik Denetleyicisi
# Beyazıt tarafından yapıldı

import os
import sys
import hashlib
import datetime
import pyperclip
import requests
import string
import random
import re
import time
import json
import math
from getpass import getpass
from collections import defaultdict
from dotenv import load_dotenv

# .env dosyasını yükle
load_dotenv()

# Sabitler
SAVED_PASSWORDS_FILE = "kaydedilen_sifreler.txt"
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
HIBP_EMAIL_API_URL = "https://haveibeenpwned.com/api/v3/"
HIBP_API_KEY = os.getenv('HIBP_API_KEY', '')  # Environment variable(env)'dan oku
CACHE_FILE = "hibp_cache.json"
RATE_LIMIT_DELAY = 1.5  # HIBP rate limit: 1.5 saniye/request

# Global cache ve rate limit değişkenleri
hibp_cache = {}
last_api_call = 0
common_passwords = set()  # Offline mod için

# Terminal çıktısı için ANSI renkleri
COLORS = {
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "blue": "\033[94m",
    "magenta": "\033[95m",
    "cyan": "\033[96m",
    "white": "\033[97m",
    "reset": "\033[0m"
}

# Ekranı temizleme fonksiyonu (çapraz platform)
def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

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
    """Yaygın şifreleri yükle (offline mod için)"""
    global common_passwords
    # En yaygın 1000 şifreyi hardcode olarak ekle
    common_list = [
        "123456", "password", "123456789", "12345678", "12345", "1234567", "1234567890",
        "qwerty", "abc123", "111111", "123123", "admin", "letmein", "welcome", "monkey",
        "1234", "dragon", "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
        "jordan", "harley", "robert", "matthew", "daniel", "andrew", "joshua", "anthony",
        "william", "david", "charles", "thomas", "christopher", "joseph", "michael", "john",
        "password1", "123qwe", "1q2w3e4r", "1qaz2wsx", "qwertyuiop", "asdfghjkl", "zxcvbnm",
        "password123", "admin123", "root", "toor", "pass", "test", "guest", "user", "demo",
        "sample", "example", "default", "changeme", "temp", "temporary", "login", "access"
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
    
    # Karakter frekanslarını say
    char_counts = defaultdict(int)
    for char in password:
        char_counts[char] += 1
    
    # Shannon entropy hesapla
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
        'repeated_chars': r'(.)\1{2,}',  # 3 veya daha fazla tekrar eden karakter
        'common_substitutions': r'(@|4|3|1|0|5|7)',  # Yaygın karakter değişimleri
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
    
    # Uzunluk kontrolü (0-25 puan)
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
    
    # Karakter çeşitliliği (0-30 puan)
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
    
    # Entropy kontrolü (0-20 puan)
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
    
    # Yaygın kalıpları kontrol et (0 ile -15 puan arası)
    patterns = check_common_patterns(password)
    pattern_penalty = len(patterns) * 3
    score -= pattern_penalty
    
    if patterns:
        improvements.append(f"Yaygın kalıplardan kaçının: {', '.join(patterns)}")
    else:
        strengths.append("Yaygın kalıp bulunmadı")
    
    # Yaygın şifre kontrolü (offline)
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
    
    # Skor sınırları
    score = max(0, min(100, score))
    
    return score, strengths, improvements

# Şifre Oluşturucu
def create_password():
    clear_screen()
    print(f"{COLORS['cyan']}===== ŞİFRE OLUŞTURUCU ====={COLORS['reset']}\n")
    
    # Şifre uzunluğunu al
    while True:
        try:
            length = int(input("Şifre uzunluğunu girin (8-64): "))
            if 8 <= length <= 64:
                break
            else:
                print(f"{COLORS['red']}Şifre uzunluğu 8 ile 64 arasında olmalıdır.{COLORS['reset']}")
        except ValueError:
            print(f"{COLORS['red']}Lütfen geçerli bir sayı girin.{COLORS['reset']}")
    
    # Karakter türlerini al
    use_lowercase = input("Küçük harfler dahil edilsin mi? (e/h): ").lower() == 'e'
    use_uppercase = input("Büyük harfler dahil edilsin mi? (e/h): ").lower() == 'e'
    use_numbers = input("Sayılar dahil edilsin mi? (e/h): ").lower() == 'e'
    use_symbols = input("Semboller dahil edilsin mi? (e/h): ").lower() == 'e'
    
    # En az bir karakter türünün seçildiğinden emin ol
    if not any([use_lowercase, use_uppercase, use_numbers, use_symbols]):
        print(f"{COLORS['red']}En az bir karakter türü seçilmelidir. Varsayılan olarak küçük harfler kullanılıyor.{COLORS['reset']}")
        use_lowercase = True
    
    # Karakter havuzu oluştur
    char_pool = ''
    if use_lowercase:
        char_pool += string.ascii_lowercase
    if use_uppercase:
        char_pool += string.ascii_uppercase
    if use_numbers:
        char_pool += string.digits
    if use_symbols:
        char_pool += string.punctuation
    
    # Şifre oluştur
    password = ''.join(random.choice(char_pool) for _ in range(length))
    
    # Şifreyi göster
    print(f"\n{COLORS['green']}Oluşturulan Şifre: {COLORS['white']}{password}{COLORS['reset']}")
    
    # Panoya kopyala
    if input("\nPanoya kopyalansın mı? (e/h): ").lower() == 'e':
        pyperclip.copy(password)
        print(f"{COLORS['green']}Şifre panoya kopyalandı!{COLORS['reset']}")
    
    # Şifreyi kaydet
    if input("\nBu şifre kaydedilsin mi? (e/h): ").lower() == 'e':
        website = input("Website/uygulama adını girin: ")
        username = input("Kullanıcı adı/e-posta girin: ")
        save_password(website, username, password)
        print(f"{COLORS['green']}Şifre kaydedildi!{COLORS['reset']}")
    
    input("\nAna menüye dönmek için Enter'a basın...")

# Şifreyi dosyaya kaydet
def save_password(website, username, password):
    date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(SAVED_PASSWORDS_FILE, 'a') as file:
        file.write(f"{website},{username},{password},{date}\n")

# Gelişmiş Şifre Güçlülük Denetleyicisi
def check_password_strength():
    clear_screen()
    print(f"{COLORS['cyan']}===== GELİŞMİŞ ŞİFRE GÜÇLÜLÜK DENETLEYİCİSİ ====={COLORS['reset']}")
    print(f"{COLORS['cyan']}========= Beyazıt tarafından yapıldı ========={COLORS['reset']}\n")
    
    password = getpass("Denetlenecek şifreyi girin (Yazdığınızda Gözükmeyecek Yazdığınız Zaman Entera Basın): ")
    
    if not password:
        print(f"{COLORS['red']}Şifre boş olamaz!{COLORS['reset']}")
        input("Ana menüye dönmek için Enter'a basın...")
        return
    
    print(f"\n{COLORS['cyan']}Şifre analiz ediliyor...{COLORS['reset']}")
    
    # Gelişmiş analiz yap
    score, strengths, improvements = advanced_password_strength(password)
    
    # İhlal kontrolü yap
    is_breached, breach_count = check_password_breach(password, show_details=False)
    
    # Puanı renkle göster
    if score >= 80:
        strength_text = "Çok Güçlü"
        color = COLORS['green']
        bar_char = "█"
    elif score >= 60:
        strength_text = "Güçlü"
        color = COLORS['cyan']
        bar_char = "█"
    elif score >= 40:
        strength_text = "Orta"
        color = COLORS['yellow']
        bar_char = "▓"
    elif score >= 20:
        strength_text = "Zayıf"
        color = COLORS['magenta']
        bar_char = "▒"
    else:
        strength_text = "Çok Zayıf"
        color = COLORS['red']
        bar_char = "░"
    
    # İhlal durumuna göre puanı ayarla
    if is_breached:
        if breach_count == -1:
            score = max(0, score - 30)  # Offline tespit
            strength_text = "Çok Zayıf (Yaygın Şifre)"
            color = COLORS['red']
        elif breach_count > 0:
            score = max(0, score - 40)  # Online tespit
            strength_text = "Çok Zayıf (Sızdırılmış)"
            color = COLORS['red']
    
    clear_screen()
    print(f"{COLORS['cyan']}===== ANALİZ SONUÇLARI ====={COLORS['reset']}\n")
    
    # Görsel güçlülük çubuğu
    bar_length = 50
    filled_length = int(bar_length * score // 100)
    bar = bar_char * filled_length + "░" * (bar_length - filled_length)
    
    print(f"Şifre Uzunluğu: {len(password)} karakter")
    print(f"Güçlülük Puanı: {color}{score}/100{COLORS['reset']}")
    print(f"Güçlülük Çubuğu: [{color}{bar}{COLORS['reset']}]")
    print(f"Güçlülük Seviyesi: {color}{strength_text}{COLORS['reset']}")
    
    # Entropy bilgisi
    entropy = calculate_entropy(password)
    print(f"Entropy: {entropy:.1f} bit")
    
    # İhlal durumu
    if is_breached:
        if breach_count == -1:
            print(f"\n{COLORS['red']}⚠️  UYARI: Bu şifre çok yaygın bir şifre!{COLORS['reset']}")
        elif breach_count > 0:
            print(f"\n{COLORS['red']}🚨 UYARI: Bu şifre {breach_count} veri ihlalinde bulundu!{COLORS['reset']}")
    else:
        print(f"\n{COLORS['green']}✅ Bu şifre bilinen veri ihlallerinde bulunamadı{COLORS['reset']}")
    
    # Güçlü yönler
    if strengths:
        print(f"\n{COLORS['green']}=== GÜÇLÜ YÖNLER ==={COLORS['reset']}")
        for strength in strengths:
            print(f"✅ {strength}")
    
    # İyileştirme önerileri
    if improvements:
        print(f"\n{COLORS['yellow']}=== İYİLEŞTİRME ÖNERİLERİ ==={COLORS['reset']}")
        for i, improvement in enumerate(improvements, 1):
            print(f"{i}. {improvement}")
    
    # Genel güvenlik önerileri
    print(f"\n{COLORS['cyan']}=== GÜVENLİK ÖNERİLERİ ==={COLORS['reset']}")
    print("• Her hesap için farklı şifre kullanın")
    print("• İki faktörlü kimlik doğrulamayı etkinleştirin")
    print("• Şifrelerinizi düzenli olarak değiştirin")
    print("• Şifre yöneticisi kullanmayı düşünün")
    
    input("\nAna menüye dönmek için Enter'a basın...")

# Hash Hesaplayıcı
def calculate_hash():
    clear_screen()
    print(f"{COLORS['cyan']}===== HASH HESAPLAYICI ====={COLORS['reset']}\n")
    
    text = input("Hash'lenecek metni girin: ")
    
    # Hash'leri hesapla
    md5_hash = hashlib.md5(text.encode()).hexdigest()
    sha1_hash = hashlib.sha1(text.encode()).hexdigest()
    sha256_hash = hashlib.sha256(text.encode()).hexdigest()
    sha512_hash = hashlib.sha512(text.encode()).hexdigest()
    
    # Sonuçları göster
    print(f"\n{COLORS['blue']}MD5:{COLORS['reset']} {md5_hash}")
    print(f"{COLORS['blue']}SHA-1:{COLORS['reset']} {sha1_hash}")
    print(f"{COLORS['blue']}SHA-256:{COLORS['reset']} {sha256_hash}")
    print(f"{COLORS['blue']}SHA-512:{COLORS['reset']} {sha512_hash}")
    
    # Panoya kopyala
    print("\nPanoya kopyala:")
    print("1. MD5")
    print("2. SHA-1")
    print("3. SHA-256")
    print("4. SHA-512")
    print("5. Kopyalama")
    
    choice = input("Seçiminizi girin (1-5): ")
    if choice == '1':
        pyperclip.copy(md5_hash)
        print(f"{COLORS['green']}MD5 hash panoya kopyalandı!{COLORS['reset']}")
    elif choice == '2':
        pyperclip.copy(sha1_hash)
        print(f"{COLORS['green']}SHA-1 hash panoya kopyalandı!{COLORS['reset']}")
    elif choice == '3':
        pyperclip.copy(sha256_hash)
        print(f"{COLORS['green']}SHA-256 hash panoya kopyalandı!{COLORS['reset']}")
    elif choice == '4':
        pyperclip.copy(sha512_hash)
        print(f"{COLORS['green']}SHA-512 hash panoya kopyalandı!{COLORS['reset']}")
    
    input("\nAna menüye dönmek için Enter'a basın...")

# Şifre Yöneticisi
def password_manager():
    clear_screen()
    print(f"{COLORS['cyan']}===== ŞİFRE YÖNETİCİSİ ====={COLORS['reset']}\n")
    
    # Şifre dosyasının var olup olmadığını kontrol et
    if not os.path.exists(SAVED_PASSWORDS_FILE):
        print(f"{COLORS['yellow']}Kaydedilmiş şifre bulunamadı.{COLORS['reset']}")
        input("\nAna menüye dönmek için Enter'a basın...")
        return
    
    # Şifreleri oku
    with open(SAVED_PASSWORDS_FILE, 'r') as file:
        passwords = file.readlines()
    
    if not passwords:
        print(f"{COLORS['yellow']}Kaydedilmiş şifre bulunamadı.{COLORS['reset']}")
        input("\nAna menüye dönmek için Enter'a basın...")
        return
    
    # Seçenekleri göster
    print("1. Tüm şifreleri görüntüle")
    print("2. Bir şifreyi sil")
    print("3. Bir şifreyi değiştir")
    print("4. Ana menüye dön")
    
    choice = input("\nSeçiminizi girin (1-4): ")
    
    if choice == '1':
        view_passwords(passwords)
    elif choice == '2':
        delete_password(passwords)
    elif choice == '3':
        modify_password(passwords)
    
    input("\nAna menüye dönmek için Enter'a basın...")

# Tüm şifreleri görüntüle
def view_passwords(passwords):
    clear_screen()
    print(f"{COLORS['cyan']}===== KAYDEDİLMİŞ ŞİFRELER ====={COLORS['reset']}\n")
    
    print(f"{COLORS['blue']}{'Website/Uygulama':<20} {'Kullanıcı Adı':<25} {'Şifre':<20} {'Oluşturma Tarihi'}{COLORS['reset']}")
    print("-" * 80)
    
    for i, entry in enumerate(passwords, 1):
        try:
            website, username, password, date = entry.strip().split(',', 3)
            print(f"{i:<3} {website:<20} {username:<25} {password:<20} {date}")
        except ValueError:
            print(f"{COLORS['red']}Giriş {i} okunurken hata: {entry.strip()}{COLORS['reset']}")

# Bir şifreyi sil
def delete_password(passwords):
    clear_screen()
    print(f"{COLORS['cyan']}===== ŞİFRE SİL ====={COLORS['reset']}\n")
    
    view_passwords(passwords)
    
    try:
        index = int(input("\nSilinecek şifrenin numarasını girin (iptal için 0): "))
        if index == 0:
            return
        
        if 1 <= index <= len(passwords):
            del passwords[index-1]
            
            # Güncellenmiş şifreleri dosyaya geri yaz
            with open(SAVED_PASSWORDS_FILE, 'w') as file:
                file.writelines(passwords)
            
            print(f"{COLORS['green']}Şifre başarıyla silindi!{COLORS['reset']}")
        else:
            print(f"{COLORS['red']}Geçersiz seçim.{COLORS['reset']}")
    except ValueError:
        print(f"{COLORS['red']}Lütfen geçerli bir sayı girin.{COLORS['reset']}")

# Bir şifreyi değiştir
def modify_password(passwords):
    clear_screen()
    print(f"{COLORS['cyan']}===== ŞİFRE DEĞİŞTİR ====={COLORS['reset']}\n")
    
    view_passwords(passwords)
    
    try:
        index = int(input("\nDeğiştirilecek şifrenin numarasını girin (iptal için 0): "))
        if index == 0:
            return
        
        if 1 <= index <= len(passwords):
            try:
                website, username, password, date = passwords[index-1].strip().split(',', 3)
                
                print(f"\nMevcut bilgiler:")
                print(f"Website/Uygulama: {website}")
                print(f"Kullanıcı Adı: {username}")
                print(f"Şifre: {password}")
                
                # Yeni bilgileri al
                new_website = input(f"\nYeni website/uygulama adı ('{website}' tutmak için Enter'a basın): ") or website
                new_username = input(f"Yeni kullanıcı adı ('{username}' tutmak için Enter'a basın): ") or username
                
                password_choice = input("\nNe yapmak istiyorsunuz: \n1. Mevcut şifreyi tut\n2. Yeni şifre gir\n3. Yeni şifre oluştur\nSeçiminizi girin (1-3): ")
                
                if password_choice == '2':
                    new_password = getpass("Yeni şifreyi girin (girdi gizli olacak): ")
                elif password_choice == '3':
                    # Yeni şifre oluştur
                    length = 16
                    char_pool = string.ascii_lowercase + string.ascii_uppercase + string.digits + string.punctuation
                    new_password = ''.join(random.choice(char_pool) for _ in range(length))
                    print(f"\n{COLORS['green']}Oluşturulan Şifre: {COLORS['white']}{new_password}{COLORS['reset']}")
                    
                    # Panoya kopyala
                    if input("\nPanoya kopyalansın mı? (e/h): ").lower() == 'e':
                        pyperclip.copy(new_password)
                        print(f"{COLORS['green']}Şifre panoya kopyalandı!{COLORS['reset']}")
                else:
                    new_password = password
                
                # Tarihi güncelle
                new_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                
                # Şifre girişini güncelle
                passwords[index-1] = f"{new_website},{new_username},{new_password},{new_date}\n"
                
                # Güncellenmiş şifreleri dosyaya geri yaz
                with open(SAVED_PASSWORDS_FILE, 'w') as file:
                    file.writelines(passwords)
                
                print(f"{COLORS['green']}Şifre başarıyla güncellendi!{COLORS['reset']}")
            except ValueError:
                print(f"{COLORS['red']}Giriş okunurken hata.{COLORS['reset']}")
        else:
            print(f"{COLORS['red']}Geçersiz seçim.{COLORS['reset']}")
    except ValueError:
        print(f"{COLORS['red']}Lütfen geçerli bir sayı girin.{COLORS['reset']}")

# Gelişmiş şifre ihlal kontrolü (cache ve rate limit ile)
def check_password_breach(password, show_details=True):
    """Şifrenin sızdırılıp sızdırılmadığını kontrol et (k-anonimlik, cache ve rate limit ile)"""
    if not password:
        return False, 0
    
    # Önce offline kontrolü yap
    if password.lower() in common_passwords:
        if show_details:
            print(f"\n{COLORS['red']}UYARI: Bu şifre çok yaygın bir şifre!{COLORS['reset']}")
            print(f"{COLORS['red']}Bu şifreyi derhal değiştirmeniz şiddetle önerilir.{COLORS['reset']}")
        return True, -1  # -1 = offline tespit
    
    # Şifrenin SHA-1 hash'ini oluştur
    sha1_hash = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]
    
    # Cache'de var mı kontrol et
    if prefix in hibp_cache:
        if show_details:
            print(f"\n{COLORS['cyan']}Cache'den kontrol ediliyor...{COLORS['reset']}")
        
        cached_data = hibp_cache[prefix]
        for hash_suffix, count in cached_data.items():
            if hash_suffix == suffix:
                if show_details:
                    print(f"\n{COLORS['red']}UYARI: Bu şifre {count} veri ihlalinde bulundu! (Cache){COLORS['reset']}")
                    print(f"{COLORS['red']}Bu şifreyi derhal değiştirmeniz şiddetle önerilir.{COLORS['reset']}")
                return True, int(count)
        
        if show_details:
            print(f"\n{COLORS['green']}İyi haber! Bu şifre bilinen hiçbir veri ihlalinde bulunamadı. (Cache){COLORS['reset']}")
        return False, 0
    
    try:
        # Rate limit kontrolü
        if show_details:
            print(f"\n{COLORS['cyan']}HIBP API'si sorgulanıyor...{COLORS['reset']}")
        rate_limit_check()
        
        # Hash'in ilk 5 karakterini API'ye gönder
        response = requests.get(HIBP_API_URL + prefix, timeout=10)
        
        if response.status_code == 200:
            # Yanıtı cache'e kaydet
            cache_data = {}
            hashes = (line.split(':') for line in response.text.splitlines())
            
            found = False
            breach_count = 0
            
            for hash_suffix, count in hashes:
                cache_data[hash_suffix] = count
                if hash_suffix == suffix:
                    found = True
                    breach_count = int(count)
            
            # Cache'i güncelle
            hibp_cache[prefix] = cache_data
            save_cache()
            
            if found:
                if show_details:
                    print(f"\n{COLORS['red']}UYARI: Bu şifre {breach_count} veri ihlalinde bulundu!{COLORS['reset']}")
                    print(f"{COLORS['red']}Bu şifreyi derhal değiştirmeniz şiddetle önerilir.{COLORS['reset']}")
                return True, breach_count
            else:
                if show_details:
                    print(f"\n{COLORS['green']}İyi haber! Bu şifre bilinen hiçbir veri ihlalinde bulunamadı.{COLORS['reset']}")
                return False, 0
        
        elif response.status_code == 429:
            if show_details:
                print(f"\n{COLORS['yellow']}Rate limit aşıldı. Lütfen daha sonra tekrar deneyin.{COLORS['reset']}")
            return False, -2  # -2 = rate limit
        else:
            if show_details:
                print(f"\n{COLORS['yellow']}Şifrenin sızdırılıp sızdırılmadığı kontrol edilemedi. API durum kodu: {response.status_code}{COLORS['reset']}")
            return False, -3  # -3 = API hatası
            
    except requests.exceptions.Timeout:
        if show_details:
            print(f"\n{COLORS['yellow']}API zaman aşımı. İnternet bağlantınızı kontrol edin.{COLORS['reset']}")
        return False, -4  # -4 = timeout
    except Exception as e:
        if show_details:
            print(f"\n{COLORS['yellow']}Şifrenin sızdırılıp sızdırılmadığı kontrol edilemedi: {str(e)}{COLORS['reset']}")
        return False, -5  # -5 = genel hata
    
    return False

# E-posta İhlal Denetleyicisi
def check_email_breach():
    clear_screen()
    print(f"{COLORS['cyan']}===== E-POSTA İHLAL DENETLEYİCİSİ ====={COLORS['reset']}\n")
    print(f"{COLORS['cyan']}Gerçek ihlal kontrolü için HaveIBeenPwned API kullanılıyor{COLORS['reset']}\n")
    
    # API key kontrolü
    if not HIBP_API_KEY:
        print(f"{COLORS['red']}HATA: HIBP API key bulunamadı!{COLORS['reset']}")
        print(f"{COLORS['yellow']}Lütfen .env dosyasında HIBP_API_KEY değişkenini ayarlayın.{COLORS['reset']}")
        input("Ana menüye dönmek için Enter'a basın...")
        return
    
    email = input("Kontrol edilecek e-posta adresini girin: ")
    
    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        print(f"\n{COLORS['red']}Geçersiz e-posta formatı. Lütfen geçerli bir e-posta adresi girin.{COLORS['reset']}")
        input("\nAna menüye dönmek için Enter'a basın...")
        return
    
    print(f"\n{COLORS['yellow']}E-postanın bilinen veri ihlallerinde yer alıp almadığı kontrol ediliyor...{COLORS['reset']}")
    
    try:
        # API anahtarı ile API isteğini ayarla
        headers = {
            'hibp-api-key': HIBP_API_KEY,
            'User-Agent': 'CyberSecurityChecker-MadeByBeyazit'
        }
        
        # İhlal edilen hesapları kontrol et
        breach_url = f"{HIBP_EMAIL_API_URL}breachedaccount/{email}"
        breach_response = requests.get(breach_url, headers=headers)
        
        # Hız sınırlamasından kaçınmak için gecikme ekle (HIBP API'sinin hız sınırları var)
        print(f"{COLORS['yellow']}Sonuçlar işleniyor...{COLORS['reset']}")
        time.sleep(2)
        
        # E-postanın herhangi bir paste'te görünüp görünmediğini kontrol et
        paste_url = f"{HIBP_EMAIL_API_URL}pasteaccount/{email}"
        paste_response = requests.get(paste_url, headers=headers)
        
        if breach_response.status_code == 200:
            # E-posta ihlallerde bulundu
            breaches = breach_response.json()
            breach_count = len(breaches)
            
            print(f"\n{COLORS['red']}UYARI: E-postanız {breach_count} veri ihlalinde bulundu!{COLORS['reset']}")
            print(f"{COLORS['yellow']}İhlal detayları:{COLORS['reset']}")
            
            for i, breach in enumerate(breaches, 1):
                breach_name = breach.get('Name', 'Bilinmeyen')
                breach_date = breach.get('BreachDate', 'Bilinmeyen tarih')
                breach_desc = breach.get('Description', 'Açıklama mevcut değil')
                data_classes = breach.get('DataClasses', [])
                
                print(f"{i}. {breach_name} - {breach_date}")
                if breach_desc:
                    print(f"   Açıklama: {breach_desc[:100]}...")
                if data_classes:
                    print(f"   Ele geçirilen veri: {', '.join(data_classes[:5])}")
                    if len(data_classes) > 5:
                        print(f"   ...ve {len(data_classes) - 5} daha fazla veri türü")
                print()
            
            print(f"{COLORS['red']}Bu hizmetler için şifrelerinizi derhal değiştirmeniz şiddetle önerilir.{COLORS['reset']}")
        
        elif breach_response.status_code == 404:
            # E-posta ihlallerde bulunamadı
            print(f"\n{COLORS['green']}İyi haber! E-postanız bilinen hiçbir veri ihlalinde bulunamadı.{COLORS['reset']}")
        
        elif breach_response.status_code == 429:
            print(f"\n{COLORS['yellow']}İhlal kontrolü için hız sınırı aşıldı. Lütfen daha sonra tekrar deneyin.{COLORS['reset']}")
        else:
            print(f"\n{COLORS['yellow']}E-postanın ihlal edilip edilmediği kontrol edilemedi. API durum kodu döndürdü: {breach_response.status_code}{COLORS['reset']}")
        
        # Paste'leri kontrol et
        if paste_response.status_code == 200:
            pastes = paste_response.json()
            paste_count = len(pastes)
            
            print(f"\n{COLORS['red']}E-postanız {paste_count} paste'te bulundu!{COLORS['reset']}")
            print(f"{COLORS['yellow']}Paste detayları:{COLORS['reset']}")
            
            for i, paste in enumerate(pastes, 1):
                paste_source = paste.get('Source', 'Bilinmeyen kaynak')
                paste_date = paste.get('Date', 'Bilinmeyen tarih')
                paste_title = paste.get('Title', '')
                
                print(f"{i}. {paste_source} - {paste_date}")
                if paste_title:
                    print(f"   Başlık: {paste_title}")
                print()
            
            print(f"{COLORS['red']}E-postanız bu paste'lerde açığa çıkmış olabilir. Şifrelerinizi değiştirmeyi düşünün.{COLORS['reset']}")
        
        elif paste_response.status_code == 404:
            print(f"\n{COLORS['green']}E-postanız bilinen hiçbir paste'te bulunamadı.{COLORS['reset']}")
        elif paste_response.status_code == 429:
            print(f"\n{COLORS['yellow']}Paste kontrolü için hız sınırı aşıldı. Lütfen daha sonra tekrar deneyin.{COLORS['reset']}")
        else:
            print(f"\n{COLORS['yellow']}E-postanın paste'lerde bulunup bulunmadığı kontrol edilemedi. API durum kodu döndürdü: {paste_response.status_code}{COLORS['reset']}")
        
    except Exception as e:
        print(f"\n{COLORS['red']}E-posta ihlal durumu kontrol edilirken hata: {str(e)}{COLORS['reset']}")
    
    # Her zaman güvenlik önerileri sağla
    print(f"\n{COLORS['cyan']}Güvenlik Önerileri:{COLORS['reset']}")
    print("1. Her website/hizmet için benzersiz şifreler kullanın")
    print("2. Mevcut olduğu yerlerde iki faktörlü kimlik doğrulamayı etkinleştirin")
    print("3. Hesaplarınızı düzenli olarak şüpheli aktivite için izleyin")
    print("4. Yeni şifrenizi başa dönüp oluşturabilir ve Kaydedebilirsiniz")
    
    input("\nAna menüye dönmek için Enter'a basın...")

# Ana menü
def main_menu():
    while True:
        clear_screen()
        print(f"{COLORS['cyan']}===== SİBER GÜVENLİK DENETLEYİCİSİ ====={COLORS['reset']}")
        print(f"{COLORS['cyan']}========= Beyazıt tarafından yapıldı ========={COLORS['reset']}\n")
        
        print("1. Şifre Oluşturucu")
        print("2. Şifre Güçlülük Denetleyicisi")
        print("3. Hash Hesaplayıcı")
        print("4. Şifre Yöneticisi")
        print("5. Şifre İhlal Denetleyicisi")
        print("6. E-posta İhlal Denetleyicisi")
        print("7. Çıkış")
        
        choice = input("\nSeçiminizi girin (1-7): ")
        
        if choice == '1':
            create_password()
        elif choice == '2':
            check_password_strength()
        elif choice == '3':
            calculate_hash()
        elif choice == '4':
            password_manager()
        elif choice == '5':
            password = getpass(f"\n{COLORS['yellow']}İhlaller için kontrol edilecek şifreyi girin (gizli): {COLORS['reset']}")
            if password:
                check_password_breach(password)
                input("\nAna menüye dönmek için Enter'a basın...")
            else:
                print(f"{COLORS['red']}Şifre boş olamaz!{COLORS['reset']}")
                input("Ana menüye dönmek için Enter'a basın...")
        elif choice == '6':
            check_email_breach()
        elif choice == '7':
            clear_screen()
            print(f"{COLORS['green']}Siber Güvenlik Denetleyicisi'ni kullandığınız için teşekkürler!{COLORS['reset']}")
            sys.exit(0)
        else:
            print(f"{COLORS['red']}Geçersiz seçim. Lütfen tekrar deneyin.{COLORS['reset']}")
            input("Devam etmek için Enter'a basın...")

# Giriş noktası
if __name__ == "__main__":
    try:
        # Cache ve yaygın şifreleri yükle
        load_cache()
        load_common_passwords()
        main_menu()
    except KeyboardInterrupt:
        clear_screen()
        print(f"\n{COLORS['yellow']}Program kullanıcı tarafından kesildi. Hoşçakalın!{COLORS['reset']}")
        sys.exit(0)
    except Exception as e:
        print(f"\n{COLORS['red']}Beklenmeyen bir hata oluştu: {str(e)}{COLORS['reset']}")
        print(f"{COLORS['yellow']}Bu sorun devam ederse lütfen bildirin.{COLORS['reset']}")
        sys.exit(1)