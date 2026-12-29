from django.db import migrations

# The start of each level. The original evidence of these entries wasn't kept, so nothing more exact is claimed.
LEVELS = {'malicious': 70, 'suspicious': 50, 'caution': 35, 'low': 5, 'safe': 5}


def fill(apps, schema_editor):
    checks = apps.get_model('threats', 'Event').objects.filter(kind='domain_check')
    checks.filter(score=None, verdict='caution', indicator_type='hash').update(score=45)
    for verdict, score in LEVELS.items():
        checks.filter(score=None, verdict=verdict).update(score=score)
    checks.filter(score__lt=5, verdict__in=['low', 'safe']).update(score=5)


class Migration(migrations.Migration):

    dependencies = [('threats', '0006_risk_levels')]

    operations = [migrations.RunPython(fill, migrations.RunPython.noop)]
