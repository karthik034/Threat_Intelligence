"""Create .env with a new random SECRET_KEY, or add settings that a newer version introduced."""
import secrets
from pathlib import Path

base = Path(__file__).resolve().parent
env = base / '.env'
example = (base / '.env.example').read_text(encoding='utf-8')
if not env.exists():
    env.write_text(example.replace('SECRET_KEY=\n', f'SECRET_KEY={secrets.token_urlsafe(50)}\n', 1), encoding='utf-8')
    print('Created .env')
else:
    current = env.read_text(encoding='utf-8-sig')
    known = {line.split('=', 1)[0].strip() for line in current.splitlines() if '=' in line}
    missing = [line for line in example.splitlines()
               if '=' in line and not line.startswith('#') and line.split('=', 1)[0] not in known]
    if missing:
        with env.open('a', encoding='utf-8') as file:
            file.write('\n# Added by an update. See .env.example for what these do.\n' + '\n'.join(missing) + '\n')
        print('Added new settings to .env:', ', '.join(line.split('=', 1)[0] for line in missing))
