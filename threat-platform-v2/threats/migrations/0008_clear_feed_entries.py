from django.db import migrations


def start_again(apps, schema_editor):
    """The lists are public and are downloaded again on the next visit, in the smaller format of 0009."""
    apps.get_model('threats', 'Feed').objects.update(
        updated_at=None, attempted_at=None, started_at=None, entry_count=0, error='')


class Migration(migrations.Migration):
    """Dropping the table gives its disk space back at once. Changing every row would need twice the space first."""

    dependencies = [('threats', '0007_fill_scores')]

    operations = [
        migrations.DeleteModel('FeedEntry'),
        migrations.RunSQL('DELETE FROM threats_feedevent', migrations.RunSQL.noop),
        migrations.RunPython(start_again, migrations.RunPython.noop),
    ]
