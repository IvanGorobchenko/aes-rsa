import os


S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

INV_S_BOX = [0] * 256
for i in range(256):
    INV_S_BOX[S_BOX[i]] = i

RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A]

#переводят плоский список байтов в таблицу
def bytes_to_state(data):
    return [list(data[i:i+4]) for i in range(0, 16, 4)]

def state_to_bytes(state):
    res = []
    for col in state: res.extend(col)
    return res

def rot_word(word): return word[1:] + word[:1]
def sub_word(word): return [S_BOX[b] for b in word]

def key_expansion(key):
    n = len(key) // 4
    rounds = n + 6
    expanded_key = [list(key[i:i+4]) for i in range(0, len(key), 4)]
    for i in range(n, 4 * (rounds + 1)):
        temp = expanded_key[i-1][:]
        if i % n == 0:
            temp = [S_BOX[b] for b in rot_word(temp)]
            temp[0] ^= RCON[i // n]
        elif n > 6 and i % n == 4:
            temp = sub_word(temp)
        prev_word = expanded_key[i-n]
        expanded_key.append([p ^ t for p, t in zip(prev_word, temp)])
    res = []
    for w in expanded_key: res.extend(w)
    return res

#XOR ключа раунда с текущими данными
def add_round_key(state, key_slice):
    for i in range(4):
        for j in range(4):
            state[i][j] ^= key_slice[i*4 + j]

#заменяет байты по s-box
def sub_bytes(state, box):
    for i in range(4):
        for j in range(4): state[i][j] = box[state[i][j]]

#циклический сдвиг 
def shift_rows(state, inv=False):
    for j in range(1, 4):
        row = [state[i][j] for i in range(4)]
        shift = j if not inv else -j
        row = row[shift:] + row[:shift]
        for i in range(4): state[i][j] = row[i]

def xtime(a): return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF

#умножение в поле Галуа
def g_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi: a ^= 0x1B
        b >>= 1
    return p

#перемешивание столбцов

def mix_columns(state, inv=False):
    for i in range(4):
        c = state[i][:]
        if not inv:
            state[i][0] = xtime(c[0]) ^ (xtime(c[1]) ^ c[1]) ^ c[2] ^ c[3]
            state[i][1] = c[0] ^ xtime(c[1]) ^ (xtime(c[2]) ^ c[2]) ^ c[3]
            state[i][2] = c[0] ^ c[1] ^ xtime(c[2]) ^ (xtime(c[3]) ^ c[3])
            state[i][3] = (xtime(c[0]) ^ c[0]) ^ c[1] ^ c[2] ^ xtime(c[3])
        else:
            state[i][0] = g_mul(c[0], 0x0e) ^ g_mul(c[1], 0x0b) ^ g_mul(c[2], 0x0d) ^ g_mul(c[3], 0x09)
            state[i][1] = g_mul(c[0], 0x09) ^ g_mul(c[1], 0x0e) ^ g_mul(c[2], 0x0b) ^ g_mul(c[3], 0x0d)
            state[i][2] = g_mul(c[0], 0x0d) ^ g_mul(c[1], 0x09) ^ g_mul(c[2], 0x0e) ^ g_mul(c[3], 0x0b)
            state[i][3] = g_mul(c[0], 0x0b) ^ g_mul(c[1], 0x0d) ^ g_mul(c[2], 0x09) ^ g_mul(c[3], 0x0e)

def aes_encrypt_block(data, exp_key):
    state = bytes_to_state(data)
    rounds = len(exp_key) // 16 - 1
    add_round_key(state, exp_key[:16]) #0 рануд
    for r in range(1, rounds):
        sub_bytes(state, S_BOX)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, exp_key[r*16:(r+1)*16])
    sub_bytes(state, S_BOX)
    shift_rows(state)
    add_round_key(state, exp_key[rounds*16:])
    return state_to_bytes(state)

def aes_decrypt_block(data, exp_key):
    state = bytes_to_state(data)
    rounds = len(exp_key) // 16 - 1
    add_round_key(state, exp_key[rounds*16:])
    for r in range(rounds - 1, 0, -1):
        shift_rows(state, inv=True)
        sub_bytes(state, INV_S_BOX)
        add_round_key(state, exp_key[r*16:(r+1)*16])
        mix_columns(state, inv=True)
    shift_rows(state, inv=True)
    sub_bytes(state, INV_S_BOX)
    add_round_key(state, exp_key[:16])
    return state_to_bytes(state)

def process_file(input_name, output_name, key, mode):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    input_path = os.path.join(script_dir, input_name)
    output_path = os.path.join(script_dir, output_name)

    if not os.path.exists(input_path):
        print(f"Ошибка: Файл {input_name} не найден")
        return

    exp_key = key_expansion(key)
    with open(input_path, 'rb') as f: data = f.read()

    result = bytearray()
    if mode == '1': # Encrypt
        pad = 16 - (len(data) % 16)
        data += bytes([pad] * pad)
        for i in range(0, len(data), 16):
            result.extend(aes_encrypt_block(list(data[i:i+16]), exp_key))
    else: # Decrypt
        for i in range(0, len(data), 16):
            result.extend(aes_decrypt_block(list(data[i:i+16]), exp_key))
        if result:
            pad_val = result[-1]
            result = result[:-pad_val]

    with open(output_path, 'wb') as f: f.write(result)
    print(f"Сохранено в: {output_path}")

if __name__ == "__main__":
    print("AES 128/192/256 ECB Режим")
    act = input("1 - Зашифровать, 2 - Расшифровать: ")
    fin = input("Имя исходного файла: ")
    fout = input("Имя нового файла: ")
    k_str = input("Ключ (16, 24 или 32 символа): ")
    k = k_str.encode('utf-8')
    
    if len(k) in [16, 24, 32]:
        process_file(fin, fout, k, act)
    else:
        print("Ошибка: Длина ключа должна быть 16, 24 или 32 байта")
