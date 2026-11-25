"""Parser + unit model: webpack splitting, html inline, minification, modern syntax, positions."""
import unittest
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from util import fresh_tables
from sinkaudit.parser import make_source, html_inline_script_texts, parse


class WebpackSplitting(unittest.TestCase):
    def setUp(self):
        fresh_tables()

    def test_chunk_push_form(self):
        wp = '(self.wpc=self.wpc||[]).push([[1],{10:function(e,t,n){t.a=1},20:(e,t,n)=>{t.b=2}}]);'
        s = make_source("b.js", wp)
        self.assertEqual([u.name for u in s.units], ["m10", "m20"])
        self.assertEqual(s.default.kind, "webpack-runtime")

    def test_classic_form(self):
        wp = 'var __webpack_modules__={100:function(e,t,n){},200:function(e,t,n){}};'
        s = make_source("b.js", wp)
        self.assertEqual(sorted(u.name for u in s.units), ["m100", "m200"])

    def test_css_data_module_marked(self):
        wp = '(w=w||[]).push([[1],{10:function(e,t,n){t.push([e.id,".x{}",""])},20:function(e,t,n){t.a=1}}]);'
        s = make_source("b.js", wp)
        origins = {u.name: u.origin for u in s.units}
        self.assertEqual(origins["m10"], "css-data")

    def test_not_a_module_object(self):
        # an ordinary options object must not be mistaken for a module map
        s = make_source("b.js", "var opts={onClick:function(){},onHover:function(){}}; f(opts);")
        self.assertEqual(s.units, [])


class HtmlInline(unittest.TestCase):
    def test_extracts_scripts(self):
        html = "<html><head><script>var a=location.hash;</script></head>" \
               "<body><script type='module'>el.innerHTML=a;</script>" \
               "<script src='x.js'></script></body></html>"
        texts = html_inline_script_texts("p.html", html)
        self.assertEqual(len(texts), 2)                 # external src skipped
        self.assertEqual(texts[0][0], "script#1")

    def test_position_preserved(self):
        html = "line1\n<script>\nel.innerHTML=location.hash;\n</script>"
        label, body = html_inline_script_texts("p.html", html)[0]
        s = make_source("p.html", body, "html-inline", label)
        # the innerHTML assignment is on physical line 3 of the HTML
        from sinkaudit.taint import Engine
        e = Engine(s).run()
        self.assertTrue(any(o.loc.line == 3 for o in e.observations))


class ModernSyntax(unittest.TestCase):
    def test_parses_without_fatal_error(self):
        code = b"""
        const a = obj?.x ?? 'd';
        class C { #p=1; static s=2; m(){ return this.#p; } }
        let f = async (x, ...r) => await g(x);
        import j from "x" assert { type: "json" };
        const t = `a${b}c`;
        """
        tree = parse(code)
        # tsx grammar handles all of this with no error
        self.assertFalse(tree.root_node.has_error)

    def test_minified_detected(self):
        s = make_source("m.js", "var a=1;" * 300)   # one long line
        self.assertTrue(s.minified)

    def test_positions_are_one_based(self):
        s = make_source("p.js", "\nel.innerHTML=location.hash;")
        from sinkaudit.taint import Engine
        o = Engine(s).run().observations[0]
        self.assertEqual(o.loc.line, 2)
        self.assertEqual(o.loc.col, 1)


class Origins(unittest.TestCase):
    def setUp(self):
        fresh_tables()

    def test_analytics_by_name(self):
        s = make_source("adobedtm/satellite.js", "x=1;", by_name=True)
        self.assertEqual(s.origin, "analytics")

    def test_vendor_by_name(self):
        s = make_source("vendor/jquery.min.js", "x=1;", by_name=True)
        self.assertEqual(s.origin, "vendor")

    def test_app_by_default(self):
        s = make_source("src/app.js", "x=1;", by_name=True)
        self.assertEqual(s.origin, "app")

    def test_named_file_is_app(self):
        # a single file named explicitly (by_name=False) is always app
        s = make_source("jquery.min.js", "x=1;", by_name=False)
        self.assertEqual(s.origin, "app")


if __name__ == "__main__":
    unittest.main()
