#ifndef WB_PY_MARSHAL_H
#define WB_PY_MARSHAL_H

#include <Python.h>
#include <stdlib.h>
#include <string.h>
#include <wirebridge/bridge.h>

// Caller holds the GIL. On failure the output is empty and an exception is set.
int wb_py_registry(PyObject *specs, wb_registry *out);
int wb_py_result(PyObject *batch, wb_result *out);

static inline bool wb_py_invalid(const char *reason)
{
    PyErr_SetString(PyExc_ValueError, reason);
    return false;
}

static inline bool wb_py_count(PyObject *obj, uint32_t limit, uint32_t *count)
{
    if (!PyTuple_CheckExact(obj)) {
        PyErr_SetString(PyExc_TypeError, "expected a tuple");
        return false;
    }
    Py_ssize_t n = PyTuple_GET_SIZE(obj);
    if (n > limit) return wb_py_invalid("native collection limit exceeded");
    *count = (uint32_t)n;
    return true;
}

static inline bool wb_py_bool(PyObject *obj, bool *out)
{
    if (!PyBool_Check(obj)) {
        PyErr_SetString(PyExc_TypeError, "expected a boolean");
        return false;
    }
    *out = obj == Py_True;
    return true;
}

static inline bool wb_py_integer(PyObject *obj)
{
    if (PyLong_Check(obj) && !PyBool_Check(obj)) return true;
    PyErr_SetString(PyExc_TypeError, "expected an integer, not a boolean or other type");
    return false;
}

static inline bool wb_py_uint(PyObject *obj, uint64_t limit, uint64_t *out)
{
    if (!wb_py_integer(obj) || PyLong_AsUInt64(obj, out) < 0) return false;
    if (*out > limit) return wb_py_invalid("integer outside native range");
    return true;
}

static inline bool wb_py_u32(PyObject *obj, uint32_t limit, uint32_t *out)
{
    uint64_t value;
    if (!wb_py_uint(obj, limit, &value)) return false;
    *out = (uint32_t)value;
    return true;
}

static inline const char *wb_py_utf8(PyObject *obj, size_t *size)
{
    if (!PyUnicode_Check(obj)) {
        PyErr_SetString(PyExc_TypeError, "expected text");
        return NULL;
    }
    if (PyUnicode_GET_LENGTH(obj) > WB_MAX_TEXT) {
        wb_py_invalid("text exceeds native limit");
        return NULL;
    }
    Py_ssize_t n;
    const char *s = PyUnicode_AsUTF8AndSize(obj, &n);
    if (!s) return NULL;
    if (n > WB_MAX_TEXT || memchr(s, 0, (size_t)n)) {
        wb_py_invalid("oversized UTF-8 text or embedded NUL");
        return NULL;
    }
    *size = (size_t)n;
    return s;
}

static inline char *wb_py_copy_text(PyObject *obj)
{
    size_t size;
    const char *s = wb_py_utf8(obj, &size);
    if (!s) return NULL;
    char *copy = malloc(size + 1);
    if (!copy) {
        PyErr_NoMemory();
        return NULL;
    }
    return memcpy(copy, s, size + 1);
}

#endif
