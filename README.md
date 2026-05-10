# Instagram Password Encryptor

> 🇧🇷 [Português](#português) · 🇺🇸 [English](#english)

---

## Português

### Sobre

Implementação do algoritmo de criptografia de senha utilizado pelo **Instagram Web** (`#PWD_BROWSER`). O script busca automaticamente as chaves públicas de criptografia diretamente dos servidores do Instagram e retorna a senha no formato exato esperado pelo formulário de cadastro/login da plataforma.

> **Aviso:** Este projeto é exclusivamente para fins de **estudo e pesquisa**. O autor não se responsabiliza por qualquer uso indevido, violação dos Termos de Serviço do Instagram ou danos causados pela utilização deste código.

---

### Como funciona na prática

1. O script abre uma sessão HTTP real contra `instagram.com/accounts/emailsignup/`
2. Extrai automaticamente os tokens de sessão da página (`LSD`, `rollout_hash`, `csrftoken`, etc.)
3. Dispara uma query GraphQL (`CAARegistrationFormDesktopQuery`) para obter a `public_key` e o `key_id` atuais
4. Cifra a senha usando **AES-256-GCM** + **NaCl SealedBox (Curve25519)** e monta o payload no formato:
   ```
   #PWD_BROWSER:10:<timestamp>:<base64>
   ```
5. Retorna a senha criptografada pronta para uso

---

### Requisitos

**Python 3.10+**

Instale as dependências:

```bash
pip install cryptography pynacl curl-cffi
```

| Pacote | Função |
|--------|--------|
| `cryptography` | Cifragem AES-256-GCM |
| `pynacl` | SealedBox Curve25519 (NaCl) |
| `curl-cffi` | Requisições HTTP com fingerprint TLS de navegador real |

---

### Como usar

```bash
python main.py
```

Exemplo de saída:

```
Enter the password to encrypt: minha_senha123
Fetching encryption keys from Instagram...

Encrypted password:
#PWD_BROWSER:10:1746842371:AQH7Aa...
```

Você também pode importar a função diretamente em outro script:

```python
from main import get_encrypted_password

encrypted = get_encrypted_password("minha_senha123")
print(encrypted)
```

---

## English

### About

Implementation of the password encryption algorithm used by **Instagram Web** (`#PWD_BROWSER`). The script automatically fetches the public encryption keys directly from Instagram's servers and returns the password in the exact format expected by the platform's signup/login form.

> **Disclaimer:** This project is intended solely for **educational and research purposes**. The author takes no responsibility for any misuse, violation of Instagram's Terms of Service, or damages caused by the use of this code.

---

### How it works

1. Opens a real HTTP session against `instagram.com/accounts/emailsignup/`
2. Automatically extracts session tokens from the page (`LSD`, `rollout_hash`, `csrftoken`, etc.)
3. Fires a GraphQL query (`CAARegistrationFormDesktopQuery`) to retrieve the current `public_key` and `key_id`
4. Encrypts the password using **AES-256-GCM** + **NaCl SealedBox (Curve25519)** and assembles the payload in the format:
   ```
   #PWD_BROWSER:10:<timestamp>:<base64>
   ```
5. Returns the encrypted password ready for use

---

### Requirements

**Python 3.10+**

Install dependencies:

```bash
pip install cryptography pynacl curl-cffi
```

| Package | Purpose |
|---------|---------|
| `cryptography` | AES-256-GCM encryption |
| `pynacl` | SealedBox Curve25519 (NaCl) |
| `curl-cffi` | HTTP requests with real browser TLS fingerprint |

---

### Usage

```bash
python main.py
```

Example output:

```
Enter the password to encrypt: my_password123
Fetching encryption keys from Instagram...

Encrypted password:
#PWD_BROWSER:10:1746842371:AQH7Aa...
```

You can also import the function directly into another script:

```python
from main import get_encrypted_password

encrypted = get_encrypted_password("my_password123")
print(encrypted)
```
