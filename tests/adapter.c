// Exercise the same static entry points that WB_PLUGIN attaches to EPAN.
#include "../src/wirebridge/_adapter/plugin.c"
#include <assert.h>

static void malformed_batches(void)
{
    PyGILState_STATE gil = PyGILState_Ensure();
    PyObject *bad = Py_BuildValue("(issii((iiiiiiysiOO))())", 2, "PROBE", "info", 0, 0,
        0, 0, 1, 1, WB_U64, 2, "", "invalid nanos", 0, Py_False, Py_False);
    assert(bad);
    // Fail after allocating the columns and item array, not just on tuple size.
    Py_ssize_t refs = Py_REFCNT(bad);
    for (int i = 0; i < 1000; ++i) {
        wb_result out = {0};
        assert(wb_py_result(bad, &out) == -1 && PyErr_Occurred());
        assert(!out.fields && !out.protocol && !out.info);
        PyErr_Clear();
        wb_release(&out);
    }
    assert(Py_REFCNT(bad) == refs);
    Py_DECREF(bad);
    PyGILState_Release(gil);
}

int main(void)
{
    wb_registry registry = {0};
    assert(adapter.freeze(&registry) == WB_OK);
    assert(registry.count == 1 && !strcmp(registry.protocols[0].filter, "wbprobe"));
    malformed_batches();
    PyGILState_STATE gil = PyGILState_Ensure();
    Py_ssize_t refs = Py_REFCNT(runtime), method_refs = Py_REFCNT(dispatch);
    PyGILState_Release(gil);
    uint8_t bytes[] = {'M', 'X'};
    wb_packet p = {.data = bytes, .captured = 2, .reported = 2, .number = 1};
    for (int i = 0; i < 10000; ++i) {
        if (i % 100 == 0) assert(adapter.reset() == WB_OK);
        wb_result result = {0};
        bytes[0] = i % 3 == 0 ? 0 : i % 3 == 1 ? 6 : 'M';
        int status = adapter.dispatch(0, -1, &p, &result);
        if (bytes[0] == 'M') {
            assert(status == WB_OK && wb_validate(registry.protocols, &p, &result));
            assert(result.count == 1 && result.fields[0].length == 1);
        } else {
            assert(status == (bytes[0] ? WB_INVALID : WB_CALLBACK));
            assert(result.count == 0 && !result.fields && !result.info);
        }
        wb_release(&result);
    }
    gil = PyGILState_Ensure();
    assert(!PyErr_Occurred());
    assert(Py_REFCNT(runtime) == refs && Py_REFCNT(dispatch) == method_refs);
    PyGILState_Release(gil);
    return 0;
}
