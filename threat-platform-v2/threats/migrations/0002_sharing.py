from django.db import migrations, models


def set_type(apps, schema_editor):
    apps.get_model('threats', 'Event').objects.filter(kind='domain_check').update(indicator_type='domain')


class Migration(migrations.Migration):
    dependencies = [('threats', '0001_initial')]

    operations = [
        migrations.RenameModel('DomainRule', 'Rule'),
        migrations.RenameField('Rule', 'domain', 'value'),
        migrations.RenameField('Event', 'domain', 'indicator'),
        migrations.AlterField('Event', 'indicator', models.CharField(blank=True, max_length=2048)),
        migrations.AddField('Event', 'indicator_type', models.CharField(
            blank=True, max_length=10, default='', choices=[
                ('domain', 'Domain'), ('ip', 'IP address'), ('url', 'Web address'), ('hash', 'File hash')]),
            preserve_default=False),
        migrations.RunPython(set_type, migrations.RunPython.noop),
    ]
