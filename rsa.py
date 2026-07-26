import secrets

#тест Миллера — Рабина
def is_prime(n, k=5):
    if n <= 3: return n > 1
    if n % 2 == 0: return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = secrets.randbelow(n - 4) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

#генерирует случайное простое число
def generate_prime(bits=1024):
    while True:
        p = secrets.randbits(bits)
        if p % 2 != 0 and is_prime(p):
            return p


def generate_keys(bits=1024):
    #генерируем два больших простых числа
    p = generate_prime(bits)
    q = generate_prime(bits)
    
    #вычисляем модуль n и phi
    n = p * q
    phi = (p - 1) * (q - 1)
    
    e = 65537
    
    try:
        d = pow(e, -1, phi) #модульная инверсия
    except ValueError:
        return generate_keys(bits)
    
    return (e, n), (d, n)



def encrypt(message_bytes, public_key):
    e, n = public_key
    #превращаем байты в одно большое целое число
    m = int.from_bytes(message_bytes, 'big')
    
    #сообщение должно быть меньше модуля n
    if m >= n:
        raise ValueError("Сообщение слишком длинное для этого ключа (превышает модуль n)")
    
    #c = m^e mod n
    c = pow(m, e, n)
    return c

def decrypt(ciphertext, private_key):
    d, n = private_key
    
    #m = c^d mod n
    m = pow(ciphertext, d, n)
    
    # Превращаем число обратно в байты
    # Вычисляем, сколько байт нужно для этого числа
    byte_len = (m.bit_length() + 7) // 8
    return m.to_bytes(byte_len, 'big')



import os

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))

    print("--- Программа RSA (Большие числа) ---")
    print("1. Сгенерировать новую пару ключей")
    print("2. Зашифровать файл")
    print("3. Расшифровать файл")
    
    choice = input("\nВыберите действие (1-3): ")

    if choice == '1':
        bits = int(input("Введите длину ключа (1024/2048): "))
        pub, priv = generate_keys(bits)
        
        with open(os.path.join(script_dir, "public_key.txt"), "w") as f:
            f.write(f"e: {pub[0]}\nn: {pub[1]}")
        with open(os.path.join(script_dir, "private_key.txt"), "w") as f:
            f.write(f"d: {priv[0]}\nn: {priv[1]}")
            
        print(f"\n[КЛЮЧИ СОХРАНЕНЫ в папку: {script_dir}]")
        print(f"Публичный: {pub}\nПриватный: {priv}")

    elif choice in ('2', '3'):
        file_path = input("Введите путь к файлу: ")
        if not os.path.isabs(file_path):
            file_path = os.path.join(script_dir, file_path)

        if not os.path.exists(file_path):
            print(f"Ошибка: Файл {file_path} не найден!")
            return

        exp = int(input("Введите экспоненту (e или d): "))
        n = int(input("Введите модуль (n): "))
        key = (exp, n)

        if choice == '2':
            with open(file_path, 'rb') as f:
                data = f.read()
            try:
                result_int = encrypt(data, key)
                output_path = os.path.join(script_dir, "encrypted.txt")
                with open(output_path, "w") as f:
                    f.write(hex(result_int))
                print(f"Готово! Шифр сохранен в: {output_path}")
            except Exception as e:
                print(f"Ошибка: {e}")

        else:
            with open(file_path, 'r') as f:
                hex_data = f.read().strip().replace(" ", "").replace("\n", "")
            try:
                ciphertext = int(hex_data, 16)
                decrypted_bytes = decrypt(ciphertext, key)
                output_path = os.path.join(script_dir, "decrypted_result.txt")
                with open(output_path, "wb") as f:
                    f.write(decrypted_bytes)
                print(f"Готово! Результат сохранен в: {output_path}")
            except Exception as e:
                print(f"Ошибка: {e}")

if __name__ == "__main__":
    main()

