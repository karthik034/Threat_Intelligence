"""Create .env with a new random SECRET_KEY. Does nothing if .env exists."""
import secrets
from pathlib import Path

base = Path(__file__).resolve().parent
env = base / '.env'
if not env.exists():
    text = (base / '.env.example').read_text(encoding='utf-8')
    env.write_text(text.replace('SECRET_KEY=\n', f'SECRET_KEY={secrets.token_urlsafe(50)}\n', 1), encoding='utf-8')
    print('Created .env')
