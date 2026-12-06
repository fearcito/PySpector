"""ORM001 fires only when the formatted string is text()'s first argument (found on a real repository: 74
matplotlib ``ax.text(x, y, fmt.format(v))`` calls were reported as Critical SQL injection)."""
import pytest

from tests.unit.test_missing_rules import fires, not_fires


@pytest.mark.parametrize("code", [
    'session.execute(text(f"SELECT * FROM users WHERE id={uid}"))',
    'session.execute(sa.text(rf"SELECT * FROM t WHERE c={c}"))',
    "session.execute(text(\"SELECT * FROM users WHERE name='%s'\" % name))",
    "session.execute(text('SELECT * FROM users WHERE name=%s' % name))",
    'session.execute(text("SELECT * FROM users WHERE id={}".format(uid)))',
    "db.execute(text( 'DELETE FROM t WHERE id={0}'.format(i) ))",
])
def test_formatted_sql_in_text_fires(code):
    assert fires(code, "ORM001"), code


@pytest.mark.parametrize("code", [
    "ax.text(v, yi, ' ' + fmt.format(v) + unit, va='center', fontsize=9)",
    "ax.text(4.6, E, r'$%d\\frac{1}{2}$' % n if n else r'$\\frac{1}{2}$', fontsize=9)",
    "plt.text(0.5, 0.5, 'value: {}'.format(x))",
    'session.execute(text("SELECT * FROM users WHERE id = :uid"), {"uid": uid})',
    "label = gettext('Hello %s') % name",
])
def test_non_sql_or_static_text_does_not_fire(code):
    assert not_fires(code, "ORM001"), code
