import sys

def check_django():
    try:
        import django
        version = django.get_version()
        print(f"[TEST] Django version installed: {version}")
        
        # Эмуляция зависимости от старой версии
        if int(version.split('.')[0]) >= 4:
            print("[FAIL] Incompatible Django version found!")
            return False
        return True
    except ImportError:
        return False

def check_requests():
    try:
        import requests
        # Простая проверка, что библиотека работает
        requests.Session()
        print(f"[TEST] Requests {requests.__version__} is OK")
        return True
    except:
        return False

if __name__ == "__main__":
    # Запускаем проверки
    if not check_requests():
        sys.exit(1)
        
    if not check_django():
        sys.exit(1)
        
    print("[SUCCESS] All tests passed")
    sys.exit(0)
