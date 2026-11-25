"""Engine behaviour: flow-sensitivity, guards, sinks, sources, inter-procedural, false positives."""
import unittest

from util import observe, tainted_sinks, sink_labels, records, find


class FlowSensitivity(unittest.TestCase):
    def test_direct(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = location.hash;"))

    def test_through_variable(self):
        self.assertIn("innerHTML =", tainted_sinks("var x=location.hash; var y=x; el.innerHTML=y;"))

    def test_reassignment_kills_taint(self):
        # the key flow-sensitivity win over the regex era
        self.assertEqual(tainted_sinks("var x=location.hash; x='safe'; el.innerHTML=x;"), [])

    def test_template_literal(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML=`<b>${location.hash}</b>`;"))

    def test_concat(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML='<b>'+location.search+'</b>';"))

    def test_ternary_joins_both_arms(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = c ? location.hash : 'x';"))

    def test_receiver_method_source(self):
        # location.hash.slice(1) - the source is the receiver of a method call
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = location.hash.slice(1);"))

    def test_method_chain_passthrough(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = location.search.replace('a','b').trim();"))


class Branches(unittest.TestCase):
    def test_guard_on_one_branch_is_not_trusted(self):
        code = "var x=location.hash; if(c){x=DOMPurify.sanitize(x)} el.innerHTML=x;"
        f = find(code, "innerHTML")
        self.assertEqual(f[0]["verdict"], "UNSANITIZED")

    def test_guard_on_both_branches_is_trusted(self):
        code = ("var x=location.hash; if(c){x=DOMPurify.sanitize(x)}else{x=DOMPurify.sanitize(x)}"
                " el.innerHTML=x;")
        f = find(code, "innerHTML")
        self.assertEqual(f[0]["verdict"], "SANITIZED")


class Guards(unittest.TestCase):
    def test_dompurify_strong_html(self):
        f = find("el.innerHTML = DOMPurify.sanitize(location.hash);", "innerHTML")
        self.assertEqual(f[0]["verdict"], "SANITIZED")

    def test_wrong_context_guard_is_mismatch(self):
        f = find("el.innerHTML = encodeURIComponent(location.hash);", "innerHTML")
        self.assertEqual(f[0]["verdict"], "MISMATCH")

    def test_encodeURIComponent_right_context_for_url(self):
        f = find("location.href = encodeURIComponent(location.hash);", ".href")
        # url sink + url-context strong sanitizer -> sanitized
        self.assertEqual(f[0]["verdict"], "SANITIZED")

    def test_numeric_coercion_sanitizes(self):
        f = find("el.innerHTML = parseInt(location.hash);", "innerHTML")
        self.assertEqual(f[0]["verdict"], "SANITIZED")

    def test_weak_guard_is_partial_or_mismatch(self):
        f = find("location.href = encodeURI(location.hash);", ".href")
        self.assertIn(f[0]["verdict"], ("PARTIAL", "MISMATCH"))

    def test_validator_gate(self):
        f = find("var x=location.hash; if(isInt(x)){el.innerHTML=x}", "innerHTML")
        self.assertEqual(f[0]["verdict"], "SANITIZED")


class Sinks(unittest.TestCase):
    def test_eval(self):
        self.assertIn("eval()", tainted_sinks("eval(location.hash);"))

    def test_new_function(self):
        self.assertIn("new Function()", tainted_sinks("new Function(location.hash);"))

    def test_document_write(self):
        self.assertIn("document.write()", tainted_sinks("document.write(location.hash);"))

    def test_insert_adjacent_html_second_arg(self):
        # position arg is a constant; the html arg (index 1) is the tainted one
        self.assertIn("insertAdjacentHTML()", tainted_sinks("el.insertAdjacentHTML('beforeend', location.hash);"))

    def test_settimeout_string_is_sink(self):
        self.assertIn("setTimeout/Interval(string)", tainted_sinks("setTimeout('x='+location.hash, 10);"))

    def test_settimeout_function_is_not_sink(self):
        self.assertNotIn("setTimeout/Interval(string)", tainted_sinks("setTimeout(function(){go()}, 10);"))

    def test_setattribute_onclick(self):
        self.assertTrue(any("setAttribute(onclick)" == s for s in tainted_sinks("el.setAttribute('onclick', location.hash);")))

    def test_jquery_html_gated_off_without_signature(self):
        self.assertNotIn("jQuery .html()", tainted_sinks("$(s).html(location.hash);", jquery=False))

    def test_jquery_html_fires_with_signature(self):
        self.assertIn("jQuery .html()", tainted_sinks("$(s).html(location.hash);", jquery=True))

    def test_dangerously_set_inner_html_object(self):
        code = "React.createElement('div',{dangerouslySetInnerHTML:{__html:location.hash}});"
        self.assertIn("dangerouslySetInnerHTML", tainted_sinks(code))

    def test_dangerously_set_inner_html_jsx(self):
        code = "var x = <div dangerouslySetInnerHTML={{__html: location.hash}} />;"
        self.assertIn("dangerouslySetInnerHTML", tainted_sinks(code))


class Sources(unittest.TestCase):
    def test_cookie(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = document.cookie;"))

    def test_storage(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = localStorage.getItem('k');"))

    def test_urlsearchparams_get_gated_on_receiver(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = params.get('q');"))
        # an unrelated .get() on a non-params receiver is not a source
        self.assertEqual(tainted_sinks("el.innerHTML = cache.get('q');"), [])

    def test_postmessage_requires_listener(self):
        # no message listener in the unit -> postMessage data suppressed
        self.assertEqual(tainted_sinks("function h(e){ el.innerHTML = e.data; }"), [])

    def test_postmessage_with_listener(self):
        code = "window.addEventListener('message', function(e){ el.innerHTML = e.data; });"
        self.assertIn("innerHTML =", tainted_sinks(code))

    def test_form_value(self):
        self.assertIn("innerHTML =", tainted_sinks("el.innerHTML = e.target.value;"))


class InterProcedural(unittest.TestCase):
    def test_param_to_sink(self):
        self.assertIn("innerHTML =", tainted_sinks("function r(p){el.innerHTML=p} r(location.hash);"))

    def test_param_to_return_wrapper(self):
        self.assertIn("innerHTML =", tainted_sinks("function w(p){return '<b>'+p} el.innerHTML=w(location.hash);"))

    def test_two_level(self):
        code = "function inner(p){el.innerHTML=p} function outer(q){inner(q)} outer(location.hash);"
        self.assertIn("innerHTML =", tainted_sinks(code))

    def test_sanitizing_wrapper_blocks(self):
        code = "function clean(p){return DOMPurify.sanitize(p)} el.innerHTML=clean(location.hash);"
        f = find(code, "innerHTML")
        self.assertEqual(f[0]["verdict"], "SANITIZED")

    def test_untainted_arg_no_finding(self):
        self.assertEqual(tainted_sinks("function r(p){el.innerHTML=p} r('static');"), [])


class FalsePositives(unittest.TestCase):
    def test_detached_element_href_suppressed(self):
        code = "var a=document.createElement('a'); a.href=location.hash;"
        self.assertEqual(tainted_sinks(code), [])

    def test_attached_element_href_not_suppressed(self):
        code = "var a=document.createElement('a'); a.href=location.hash; document.body.appendChild(a);"
        self.assertIn(".href =", tainted_sinks(code))

    def test_static_string_no_taint(self):
        self.assertEqual(tainted_sinks("el.innerHTML = '<b>hello</b>';"), [])

    def test_length_is_numeric(self):
        self.assertEqual(tainted_sinks("el.innerHTML = location.hash.length;"), [])


class Confidence(unittest.TestCase):
    def test_direct_is_high(self):
        f = find("el.innerHTML = location.hash;", "innerHTML")
        self.assertEqual(f[0]["confidence"], "high")

    def test_interproc_is_medium(self):
        f = find("function r(p){el.innerHTML=p} r(location.hash);", "innerHTML")
        self.assertEqual(f[0]["confidence"], "medium")


if __name__ == "__main__":
    unittest.main()


class WebpackBoundary(unittest.TestCase):
    def test_require_default_export(self):
        code = ('(w=w||[]).push([[1],{101:function(e,t,n){t.exports=function(p){e.innerHTML=p}},'
                '102:function(e,t,n){var r=n(101);r(location.hash)}}]);')
        self.assertIn("innerHTML =", tainted_sinks(code))

    def test_require_named_member(self):
        code = ('(w=w||[]).push([[1],{5:function(e,t,n){t.render=function(p){e.innerHTML=p}},'
                '6:function(e,t,n){var m=n(5);m.render(location.hash)}}]);')
        self.assertIn("innerHTML =", tainted_sinks(code))

    def test_require_sanitized_is_p5(self):
        code = ('(w=w||[]).push([[1],{1:function(e,t,n){t.exports=function(p){e.innerHTML=p}},'
                '2:function(e,t,n){var r=n(1);r(DOMPurify.sanitize(location.hash))}}]);')
        f = find(code, "innerHTML")
        self.assertEqual(f[0]["verdict"], "SANITIZED")
