"""Static checks that need no Flask/DB: every template parses and every url_for() target exists.
Catches the most common refactor mistakes (renamed route, typo in a template) before deploy."""
import ast, glob, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _endpoints():
    tree = ast.parse(open(os.path.join(ROOT, 'app.py'), encoding='utf-8').read())
    names = {'static'}
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef):
            for d in n.decorator_list:
                if ast.unparse(d).startswith(('app.route', 'app.get', 'app.post')):
                    names.add(n.name)
    return names


def test_every_url_for_target_exists():
    eps, bad = _endpoints(), []
    for f in glob.glob(os.path.join(ROOT, 'templates', '*.html')) + [os.path.join(ROOT, 'app.py')]:
        for m in re.finditer(r"url_for\(\s*['\"]([A-Za-z0-9_]+)['\"]", open(f, encoding='utf-8').read()):
            if m.group(1) not in eps:
                bad.append((os.path.basename(f), m.group(1)))
    assert not bad, bad


def test_all_templates_parse():
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader(os.path.join(ROOT, 'templates')))
    for name in ('tojson', 'local_dt', 'ago'):
        env.filters.setdefault(name, lambda *a, **k: '')
    for f in sorted(glob.glob(os.path.join(ROOT, 'templates', '*.html'))):
        env.parse(open(f, encoding='utf-8').read())


def test_app_compiles():
    import py_compile
    py_compile.compile(os.path.join(ROOT, 'app.py'), doraise=True)


def test_no_template_trusts_the_stale_profile_picture_path():
    """Fig. 5 regression: templates must ask profile_picture_url(), never the raw (possibly dead) path column."""
    for f in glob.glob(os.path.join(ROOT, 'templates', '*.html')):
        assert 'profile_picture_path' not in open(f, encoding='utf-8').read(), f
