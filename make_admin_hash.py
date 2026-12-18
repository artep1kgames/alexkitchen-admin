from getpass import getpass
from argon2 import PasswordHasher

password = getpass('Новый пароль администратора: ')
confirm = getpass('Повторите пароль: ')
if not password or password != confirm:
    raise SystemExit('Пароли пустые или не совпадают.')
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
print('\nХеш для ADMIN_USERS (в .env каждый $ замените на $$):')
print(ph.hash(password))
