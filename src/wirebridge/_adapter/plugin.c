#include "marshal.h"
#include <dlfcn.h>
#include <stdio.h>
#include <wirebridge/plugin.h>

#if defined(Py_GIL_DISABLED) && Py_GIL_DISABLED
#error "WireBridge requires the GIL build of CPython"
#endif

// Owned references survive capture changes. EPAN calls us synchronously.
static PyObject *runtime, *packet_type, *dispatch;

static PyStatus add_path(PyConfig *config, const char *path)
{
    wchar_t *wide = Py_DecodeLocale(path, NULL);
    if (!wide) return PyStatus_NoMemory();
    PyStatus status = PyWideStringList_Append(&config->module_search_paths, wide);
    PyMem_RawFree(wide);
    return status;
}

static bool initialize(void)
{
    // EPAN loads local symbols. Standard-library extensions need the host's
    // already linked libpython visible to the dynamic loader.
    if (!dlopen(WB_PY_LIBRARY, RTLD_NOW | RTLD_NOLOAD | RTLD_GLOBAL)) return false;
    PyPreConfig pre;
    PyPreConfig_InitIsolatedConfig(&pre);
    const char *allocator = getenv("PYTHONMALLOC");
    if (allocator && !strcmp(allocator, "debug")) pre.allocator = PYMEM_ALLOCATOR_DEBUG;
    if (PyStatus_Exception(Py_PreInitialize(&pre))) return false;

    PyConfig config;
    PyConfig_InitIsolatedConfig(&config);
    config.site_import = 0;
    config.write_bytecode = 0;
    config.module_search_paths_set = 1;
    config.install_signal_handlers = 0;
    PyStatus status = add_path(&config, WB_PY_STDLIB);
    if (!PyStatus_Exception(status)) status = add_path(&config, WB_PY_DYNLOAD);
    if (!PyStatus_Exception(status)) status = add_path(&config, WB_PY_SDK);
    if (!PyStatus_Exception(status)) status = Py_InitializeFromConfig(&config);
    PyConfig_Clear(&config);
    return !PyStatus_Exception(status);
}

static int freeze(wb_registry *out)
{
    const char *paths = getenv("WIREBRIDGE_SCRIPTS");
    if (!paths || !*paths) {
        fprintf(stderr, "wirebridge: configure WIREBRIDGE_SCRIPTS with trusted absolute paths\n");
        return WB_FAILURE;
    }
    if (Py_IsInitialized()) {
        fprintf(stderr, "wirebridge: interpreter already active; use a single Python adapter\n");
        return WB_FAILURE;
    }
    if (!initialize()) {
        fprintf(stderr, "wirebridge: embedded CPython initialization failed\n");
        return WB_FAILURE;
    }
    int status = WB_FAILURE;
    PyObject *module = PyImport_ImportModule("wirebridge.registry");
    // After importing the SDK, only stdlib and the SDK's own __path__ are needed.
    PyObject *search = PySys_GetObject("path");
    PyObject *bundle = NULL;
    if (module && search && PyList_SetSlice(search, 2, PY_SSIZE_T_MAX, NULL) == 0) {
        bundle = PyObject_CallMethod(module, "_load", "s", paths);
    }
    if (bundle && PyTuple_CheckExact(bundle) && PyTuple_GET_SIZE(bundle) == 2) {
        runtime = Py_NewRef(PyTuple_GET_ITEM(bundle, 1));
        packet_type = PyObject_GetAttrString(module, "Packet");
        if (packet_type) dispatch = PyObject_GetAttrString(runtime, "dispatch");
        if (dispatch && wb_py_registry(PyTuple_GET_ITEM(bundle, 0), out) == 0) status = WB_OK;
    }
    if (status != WB_OK) {
        Py_CLEAR(dispatch);
        Py_CLEAR(packet_type);
        Py_CLEAR(runtime);
        fprintf(stderr, "wirebridge: script import, setup or registration failed\n");
    }
    Py_XDECREF(bundle);
    Py_XDECREF(module);
    PyErr_Clear();
    PyEval_SaveThread();
    return status;
}

static PyObject *snapshot(const wb_packet *p)
{
    PyObject *layers = PyTuple_New(p->layer_count);
    if (!layers) return NULL;
    for (uint32_t i = 0; i < p->layer_count; ++i) {
        PyObject *name = PyUnicode_FromString(p->layers[i]);
        if (!name) {
            Py_DECREF(layers);
            return NULL;
        }
        PyTuple_SET_ITEM(layers, i, name);
    }
    PyObject *pkt = PyObject_CallFunction(packet_type, "y#IssOIIOIOIsiOII",
        p->data ? (const char *)p->data : "", (Py_ssize_t)p->captured,
        p->number, p->src ? p->src : "", p->dst ? p->dst : "", p->has_ports ? Py_True : Py_False,
        p->src_port, p->dst_port, layers, p->reported, p->visited ? Py_True : Py_False,
        p->selector, p->string_selector ? p->string_selector : "", p->buffer_offset,
        p->can_desegment ? Py_True : Py_False, p->conversation_id, (unsigned)p->protocol_layer);
    Py_DECREF(layers);
    return pkt;
}

static int dissect(uint32_t id, int32_t heuristic, wb_packet *p, wb_result *out)
{
    if (p->captured > WB_MAX_PAYLOAD || (p->captured && !p->data) || p->layer_count > WB_MAX_LAYERS)
        return WB_INVALID;
    PyGILState_STATE gil = PyGILState_Ensure();
    PyObject *packet = snapshot(p);
    PyObject *reply = packet ? PyObject_CallFunction(dispatch, "IiO", id, heuristic, packet) : NULL;
    int status = WB_FAILURE;
    if (reply && PyTuple_CheckExact(reply) && PyTuple_GET_SIZE(reply) == 2) {
        PyObject *code = PyTuple_GET_ITEM(reply, 0);
        if (PyLong_CheckExact(code)) {
            switch (PyLong_AsLong(code)) {
            case 0:
                if (wb_py_result(PyTuple_GET_ITEM(reply, 1), out) == 0) status = WB_OK;
                else if (!PyErr_ExceptionMatches(PyExc_MemoryError)) status = WB_INVALID;
                break;
            case 1: status = WB_REJECT; break;
            case 2: status = WB_INVALID; break;
            case 3: status = WB_CALLBACK; break;
            }
        }
    }
    Py_XDECREF(reply);
    Py_XDECREF(packet);
    PyErr_Clear();
    PyGILState_Release(gil);
    return status;
}

static int reset(void)
{
    PyGILState_STATE gil = PyGILState_Ensure();
    PyObject *reply = PyObject_CallMethod(runtime, "reset", NULL);
    int status = reply ? WB_OK : WB_FAILURE;
    Py_XDECREF(reply);
    PyErr_Clear();
    PyGILState_Release(gil);
    return status;
}

static int preferences(uint32_t id, uint32_t count, wb_preference *prefs)
{
    if (count > WB_MAX_PREFERENCES || (count && !prefs)) return WB_INVALID;
    PyGILState_STATE gil = PyGILState_Ensure();
    int status = WB_FAILURE;
    PyObject *values = PyTuple_New(count);
    if (!values) goto done;
    for (uint32_t i = 0; i < count; i++) {
        const wb_preference *p = &prefs[i];
        PyObject *value;
        switch (p->kind) {
        case WB_PREF_BOOL: value = PyBool_FromLong(p->enabled); break;
        case WB_PREF_UINT: case WB_PREF_PORT: value = PyLong_FromUnsignedLong(p->number); break;
        case WB_PREF_STRING: value = PyUnicode_FromString(p->text); break;
        default: status = WB_INVALID; goto done;
        }
        if (!value) goto done;
        PyTuple_SET_ITEM(values, i, value);
    }
    PyObject *reply = PyObject_CallMethod(runtime, "preferences", "IO", id, values);
    if (reply) {
        status = WB_OK;
        Py_DECREF(reply);
    } else if (PyErr_ExceptionMatches(PyExc_ValueError)) status = WB_INVALID;
done:
    Py_XDECREF(values);
    PyErr_Clear();
    PyGILState_Release(gil);
    return status;
}

static const wb_runtime adapter = {
    .version = WB_ABI_VERSION, .freeze = freeze, .dispatch = dissect,
    .reset = reset, .preferences = preferences,
};
WB_PLUGIN("0.1.0b1", adapter)
