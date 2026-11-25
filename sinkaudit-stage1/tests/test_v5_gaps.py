"""Regression tests for the v5.x gap-closure work:
  - the no-known-input (P3/P4) path for unresolved-but-non-constant sink values,
  - framework router sources (Angular/Vue/React),
  - anonymous-callback parameter resolvability,
  - the SQL-vs-DOM-query shape discriminator,
  - the template-binding compiler + SFC lane classification.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from util import observe, tainted_sinks, find, fresh_tables
from sinkaudit import tables as T
from sinkaudit.parser import template_binding_texts, make_source
from sinkaudit.taint import Engine


def all_sinks(code, **kw):
    return sorted(o[0] for o in observe(code, **kw))


class NoKnownInputTier(unittest.TestCase):
    def test_pure_literal_is_not_flagged(self):
        # a provably-constant value into a sink must stay clean (no P3 noise)
        self.assertEqual(all_sinks("el.innerHTML = '<b>static</b>';"), [])

    def test_constant_concat_is_not_flagged(self):
        self.assertEqual(all_sinks("el.innerHTML = '<a>'+'b'+'</a>';"), [])

    def test_unresolved_dynamic_value_is_flagged(self):
        # no known source, but not a constant either -> surfaces for review
        self.assertIn("innerHTML =", all_sinks("el.innerHTML = makeStuff();"))

    def test_unresolved_has_no_root(self):
        f = find("el.innerHTML = someVar;")
        self.assertTrue(f and f[0]["input"] is None and f[0]["prio"] in (3, 4))

    def test_known_source_still_takes_priority_and_has_input(self):
        f = find("el.innerHTML = location.hash;", "innerHTML")
        self.assertEqual(f[0]["prio"], 1)
        self.assertIsNotNone(f[0]["input"])


class FrameworkRouterSources(unittest.TestCase):
    def test_angular_snapshot_queryparams(self):
        code = "const q = this.route.snapshot.queryParams.q; el.innerHTML = q;"
        f = find(code, "innerHTML")
        self.assertEqual(f[0]["prio"], 1)

    def test_vue_route_query(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = this.$route.query.id;"))

    def test_react_usesearchparams(self):
        self.assertIn("innerHTML =", tainted_sinks("const s = useSearchParams(); el.innerHTML = s;"))


class AnonymousCallbacks(unittest.TestCase):
    def test_sink_inside_subscribe_callback(self):
        code = "this.http.get('/x').subscribe((data) => { el.innerHTML = data; });"
        self.assertIn("innerHTML =", all_sinks(code))

    def test_sink_inside_then_callback(self):
        code = "fetch('/x').then((r) => { el.innerHTML = r; });"
        self.assertIn("innerHTML =", all_sinks(code))

    def test_named_function_still_resolves_interprocedurally(self):
        # a NAMED local function whose param feeds a sink, called with a known source
        code = "function show(h){ el.innerHTML = h; } show(location.hash);"
        self.assertIn("innerHTML =", tainted_sinks(code))


class SqlShapeDiscriminator(unittest.TestCase):
    def test_angular_debugelement_query_is_not_sql(self):
        code = "const d = fixture.debugElement.query(By.css('#x'));"
        self.assertNotIn("SQL query", all_sinks(code))

    def test_query_with_predicate_callback_is_not_sql(self):
        code = "const d = fixture.debugElement.query((de) => de.name === 'x');"
        self.assertNotIn("SQL query", all_sinks(code))

    def test_real_db_query_still_fires(self):
        self.assertIn("SQL query", all_sinks("db.query('SELECT * FROM t WHERE x=' + v);"))

    def test_db_query_with_tainted_var_still_fires(self):
        code = "const s = location.hash; pool.query(s);"
        self.assertIn("SQL query", tainted_sinks(code))


class TemplateBindingCompiler(unittest.TestCase):
    def test_vue_vhtml_compiles_to_html_sink(self):
        out = template_binding_texts("App.vue", '<template><p v-html="bio"></p></template>')
        self.assertTrue(out and "__tpl_html__(bio)" in out[0][1])

    def test_svelte_html_block(self):
        out = template_binding_texts("W.svelte", "<div>{@html raw}</div>")
        self.assertTrue(out and "__tpl_html__(raw)" in out[0][1])

    def test_angular_innerhtml_is_skipped_autosanitized(self):
        # [innerHTML] in a clearly-Angular template is auto-sanitized -> not a standalone sink
        markup = '<div><span [innerHTML]="x"></span><a routerLink="/y">z</a></div>'
        out = template_binding_texts("c.component.html", markup)
        self.assertFalse(out)

    def test_angular_attr_href_is_url_sink(self):
        markup = '<div><a [attr.href]="u">z</a>{{ s }}<b *ngIf="c"></b></div>'
        out = template_binding_texts("c.component.html", markup)
        self.assertTrue(out and "__tpl_url__(u)" in out[0][1])

    def test_angular_attr_onerror_is_js_sink(self):
        markup = '<img [attr.onerror]="p"><b *ngIf="c"></b>'
        out = template_binding_texts("c.component.html", markup)
        self.assertTrue(out and "__tpl_js__(p)" in out[0][1])

    def test_interpolation_is_not_a_sink(self):
        out = template_binding_texts("App.vue", "<template><span>{{ name }}</span></template>")
        self.assertFalse(out)

    def test_pipe_filter_is_stripped(self):
        out = template_binding_texts("App.vue", '<template><p v-html="bio | safe"></p></template>')
        self.assertTrue(out and "__tpl_html__(bio)" in out[0][1])


class SfcLaneClassification(unittest.TestCase):
    def test_sfc_extension_is_app_not_vendor(self):
        fresh_tables()
        self.assertEqual(T.file_origin("App.vue"), "app")
        self.assertEqual(T.file_origin("Widget.svelte"), "app")

    def test_real_vendor_bundle_still_vendor(self):
        fresh_tables()
        self.assertEqual(T.file_origin("node_modules/vue/dist/vue.js"), "vendor")
        self.assertEqual(T.file_origin("assets/vue.min.js"), "vendor")


if __name__ == "__main__":
    unittest.main()
