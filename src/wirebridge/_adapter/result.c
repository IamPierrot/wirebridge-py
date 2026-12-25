#include "marshal.h"

// Bounds for the packed arrays below include a terminator even for empty values.
static_assert(WB_MAX_FIELDS <= SIZE_MAX / (sizeof(wb_value) + WB_MAX_TEXT + 1));
static_assert(WB_MAX_CALLS <= SIZE_MAX / (3 * (WB_MAX_TEXT + 1)));

static bool wb_py_row(PyObject *obj, Py_ssize_t width)
{
    if (PyTuple_CheckExact(obj) && PyTuple_GET_SIZE(obj) == width) return true;
    return wb_py_invalid("malformed result tuple");
}

static bool wb_py_value(PyObject *row, wb_value *value)
{
    uint32_t kind, bit_offset, bit_length;
    if (!wb_py_u32(PyTuple_GET_ITEM(row, 4), WB_EXPERT, &kind) ||
        !wb_py_uint(PyTuple_GET_ITEM(row, 5), UINT64_MAX, &value->number) ||
        !wb_py_u32(PyTuple_GET_ITEM(row, 7), 999999999, &value->nanos) ||
        !wb_py_u32(PyTuple_GET_ITEM(row, 8), 7, &bit_offset) ||
        !wb_py_u32(PyTuple_GET_ITEM(row, 9), 64, &bit_length) ||
        !wb_py_bool(PyTuple_GET_ITEM(row, 10), &value->generated)) return false;
    value->kind = (uint16_t)kind;
    value->bit_offset = (uint8_t)bit_offset;
    value->bit_length = (uint8_t)bit_length;
    PyObject *data = PyTuple_GET_ITEM(row, 6);
    value->size = (uint32_t)PyBytes_GET_SIZE(data);
    if ((value->nanos && kind != WB_TIME) || (bit_offset && !bit_length) ||
        (bit_length && kind != WB_NONE)) return wb_py_invalid("invalid value metadata");

    // Packed kinds are native value tags, not the field's declared type.
    switch (kind) {
    case WB_STRING: case WB_EXPERT: {
        const char *s = PyBytes_AS_STRING(data);
        if (memchr(s, 0, value->size)) return wb_py_invalid("embedded NUL in result text");
        if (kind == WB_EXPERT && (!value->size || value->generated)) {
            return wb_py_invalid("invalid expert message");
        }
        PyObject *text = PyUnicode_DecodeUTF8(s, value->size, "strict");
        if (!text) return false;
        Py_DECREF(text);
        return true;
    }
    case WB_BYTES: return true;
    case WB_IPV4: return value->size == 4 || wb_py_invalid("invalid IPv4 length");
    case WB_IPV6: return value->size == 16 || wb_py_invalid("invalid IPv6 length");
    case WB_MAC: return value->size == 6 || wb_py_invalid("invalid MAC length");
    case WB_NONE: case WB_BOOL: case WB_U64: case WB_I64:
    case WB_FLOAT: case WB_DOUBLE: case WB_TIME:
        if (value->size || (kind == WB_NONE && value->number) ||
            (kind == WB_BOOL && value->number > 1) ||
            (kind == WB_FLOAT && value->number > UINT32_MAX)) {
            return wb_py_invalid("invalid packed numeric value");
        }
        return true;
    default:
        return wb_py_invalid("unknown packed value kind");
    }
}

static bool wb_py_items(PyObject *items, uint32_t limit, wb_result *out)
{
    if (!out->count) return true;
    size_t bytes = 0;
    for (uint32_t i = 0; i < out->count; ++i) {
        PyObject *row = PyTuple_GET_ITEM(items, i);
        if (!wb_py_row(row, 11)) return false;
        PyObject *data = PyTuple_GET_ITEM(row, 6);
        if (!PyBytes_CheckExact(data)) {
            PyErr_SetString(PyExc_TypeError, "expected packed value bytes");
            return false;
        }
        Py_ssize_t n = PyBytes_GET_SIZE(data);
        if (n > WB_MAX_TEXT) return wb_py_invalid("oversized result value");
        bytes += (size_t)n + 1;
    }
    out->fields = malloc(out->count * sizeof(wb_item));
    if (!out->fields) {
        PyErr_NoMemory();
        return false;
    }
    uint32_t depth = 0;
    char *cursor = NULL;
    for (uint32_t i = 0; i < out->count; ++i) {
        PyObject *row = PyTuple_GET_ITEM(items, i);
        wb_item *item = &out->fields[i];
        if (!wb_py_u32(PyTuple_GET_ITEM(row, 0), WB_MAX_FIELDS - 1, &item->slot) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 1), limit, &item->offset) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 2), limit - item->offset, &item->length) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 3), WB_MAX_DEPTH, &item->depth)) return false;
        if (!item->depth || item->depth > depth + 1) return wb_py_invalid("invalid tree depth");
        depth = item->depth;
        wb_value value = {0};
        if (!wb_py_value(row, &value)) return false;
        if (!value.kind && !value.generated && !value.bit_length) continue;
        // Ordinary wire-only results need no parallel value allocation.
        if (!out->values) {
            out->values = calloc(1, out->count * sizeof(wb_value) + bytes);
            if (!out->values) {
                PyErr_NoMemory();
                return false;
            }
            cursor = (char *)(out->values + out->count);
        }
        value.data = cursor;
        memcpy(cursor, PyBytes_AS_STRING(PyTuple_GET_ITEM(row, 6)), value.size);
        cursor += value.size + 1; // calloc supplies the trailing NUL.
        out->values[i] = value;
    }
    return true;
}

typedef struct {
    const char *text;
    size_t size;
} wb_py_name;

static char *wb_py_pack_name(char **cursor, wb_py_name name)
{
    if (!name.size) return NULL;
    char *start = *cursor;
    memcpy(start, name.text, name.size + 1);
    *cursor += name.size + 1;
    return start;
}

static bool wb_py_calls(PyObject *calls, uint32_t limit, wb_result *out)
{
    if (!out->call_count) return true;
    wb_py_name names[WB_MAX_CALLS][3];
    const int columns[] = {2, 3, 6}; // handle, table, key
    size_t bytes = 0;
    out->calls = calloc(out->call_count, sizeof(wb_call));
    if (!out->calls) {
        PyErr_NoMemory();
        return false;
    }
    for (uint32_t i = 0; i < out->call_count; ++i) {
        PyObject *row = PyTuple_GET_ITEM(calls, i);
        wb_call *call = &out->calls[i];
        uint32_t kind;
        if (!wb_py_row(row, 7) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 0), limit, &call->offset) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 1), limit - call->offset, &call->length) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 4), WB_STR, &kind) ||
            !wb_py_u32(PyTuple_GET_ITEM(row, 5), UINT32_MAX, &call->binding.number)) return false;
        call->binding.kind = (uint8_t)kind;
        for (size_t j = 0; j < 3; ++j) {
            wb_py_name *name = &names[i][j];
            name->text = wb_py_utf8(PyTuple_GET_ITEM(row, columns[j]), &name->size);
            if (!name->text) return false;
            if (name->size) bytes += name->size + 1;
        }
        bool handle = names[i][0].size != 0, table = names[i][1].size != 0;
        bool key = names[i][2].size != 0;
        if (!call->length || handle == table || key != (kind == WB_STR) ||
            (handle && key) || ((handle || key) && call->binding.number)) {
            return wb_py_invalid("invalid child call");
        }
    }
    out->call_text = malloc(bytes);
    if (!out->call_text) {
        PyErr_NoMemory();
        return false;
    }
    char *cursor = out->call_text;
    for (uint32_t i = 0; i < out->call_count; ++i) {
        wb_call *call = &out->calls[i];
        call->handle = wb_py_pack_name(&cursor, names[i][0]);
        call->binding.table = wb_py_pack_name(&cursor, names[i][1]);
        call->binding.key = wb_py_pack_name(&cursor, names[i][2]);
    }
    return true;
}

static bool wb_py_column(PyObject *obj, bool publish, char **out)
{
    if (!publish || (PyUnicode_Check(obj) && !PyUnicode_GET_LENGTH(obj))) {
        size_t size;
        return wb_py_utf8(obj, &size) != NULL;
    }
    *out = wb_py_copy_text(obj);
    return *out != NULL;
}

int wb_py_result(PyObject *batch, wb_result *out)
{
    *out = (wb_result){0};
    if (!wb_py_row(batch, 7)) return -1;
    PyObject *items = PyTuple_GET_ITEM(batch, 5), *calls = PyTuple_GET_ITEM(batch, 6);
    PyObject *request = PyTuple_GET_ITEM(batch, 4);
    if (!wb_py_count(items, WB_MAX_FIELDS, &out->count) ||
        !wb_py_count(calls, WB_MAX_CALLS, &out->call_count) ||
        !wb_py_u32(PyTuple_GET_ITEM(batch, 0), WB_MAX_PAYLOAD, &out->consumed) ||
        !wb_py_u32(PyTuple_GET_ITEM(batch, 3), WB_MAX_PAYLOAD, &out->desegment_offset) ||
        !wb_py_integer(request) || PyLong_AsInt32(request, &out->desegment_length) < 0) goto fail;
    uint32_t limit = WB_MAX_PAYLOAD;
    if (!out->consumed || (!out->desegment_length && out->desegment_offset)) {
        wb_py_invalid("invalid consumed length or TCP offset");
        goto fail;
    }
    if (out->desegment_length) {
        limit = out->desegment_offset;
        if (limit >= out->consumed || (!limit && out->count) ||
            out->consumed - limit == WB_MAX_PAYLOAD || out->desegment_length < WB_ONE_MORE_SEGMENT ||
            out->desegment_length > (int32_t)(WB_MAX_PAYLOAD - (out->consumed - limit))) {
            wb_py_invalid("invalid TCP reassembly request");
            goto fail;
        }
    }
    // The native core validates against the actual captured length, not consumed.
    if (!wb_py_column(PyTuple_GET_ITEM(batch, 1), limit != 0, &out->protocol) ||
        !wb_py_column(PyTuple_GET_ITEM(batch, 2), limit != 0, &out->info) ||
        !wb_py_items(items, limit, out) || !wb_py_calls(calls, limit, out)) goto fail;
    return 0;
fail:
    wb_release(out);
    return -1;
}
