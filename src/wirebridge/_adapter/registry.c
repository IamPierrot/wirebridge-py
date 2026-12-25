#include "marshal.h"

// Indexed by the corresponding Python IntEnum, not by EPAN constants.
static const uint8_t wb_py_types[] = {
    WB_NONE, WB_BOOL, WB_U8, WB_U16, WB_U32, WB_U64, WB_I8, WB_I16, WB_I32,
    WB_I64, WB_STRING, WB_CSTRING, WB_BYTES, WB_IPV4, WB_IPV6, WB_MAC, WB_FLOAT,
    WB_DOUBLE, WB_TIME, WB_BITS, WB_EXPERT,
};
static const uint8_t wb_py_displays[] = {WB_BASE_NONE, WB_DEC, WB_HEX};
static const uint8_t wb_py_encodings[] = {WB_DEFAULT, WB_BIG, WB_LITTLE, WB_UTF8, WB_ASCII};
static const uint8_t wb_py_bindings[] = {WB_UINT, WB_STR, WB_DECODE_AS};
static const uint8_t wb_py_preferences[] = {WB_PREF_BOOL, WB_PREF_UINT, WB_PREF_STRING, WB_PREF_PORT};

static char *wb_py_text_attr(PyObject *obj, const char *name)
{
    PyObject *value = PyObject_GetAttrString(obj, name);
    if (!value) return NULL;
    char *s = wb_py_copy_text(value);
    Py_DECREF(value);
    return s;
}

static bool wb_py_bool_attr(PyObject *obj, const char *name, bool *out)
{
    PyObject *value = PyObject_GetAttrString(obj, name);
    if (!value) return false;
    bool ok = wb_py_bool(value, out);
    Py_DECREF(value);
    return ok;
}

static bool wb_py_number_attr(PyObject *obj, const char *name, uint64_t limit, uint64_t *out)
{
    PyObject *value = PyObject_GetAttrString(obj, name);
    if (!value) return false;
    bool ok = wb_py_uint(value, limit, out);
    Py_DECREF(value);
    return ok;
}

static bool wb_py_enum_attr(PyObject *obj, const char *name, const uint8_t *map,
                            size_t count, uint8_t *out)
{
    uint64_t index;
    if (!wb_py_number_attr(obj, name, count - 1, &index)) return false;
    *out = map[index];
    return true;
}

static int wb_py_compare_labels(const void *a, const void *b)
{
    uint64_t x = ((const wb_label *)a)->number;
    uint64_t y = ((const wb_label *)b)->number;
    return (x > y) - (x < y);
}

static bool wb_py_labels(PyObject *mapping, wb_field *field, uint32_t *remaining)
{
    Py_ssize_t n = PyMapping_Size(mapping);
    if (n < 0) return false;
    if (!n) return true;
    if (n > *remaining) return wb_py_invalid("too many value labels");
    field->values = calloc((size_t)n, sizeof(wb_label));
    if (!field->values) {
        PyErr_NoMemory();
        return false;
    }
    PyObject *iter = PyObject_GetIter(mapping);
    if (!iter) return false;
    PyObject *key;
    int next;
    while ((next = PyIter_NextItem(iter, &key)) == 1) {
        if (field->value_count == n) {
            Py_DECREF(key);
            Py_DECREF(iter);
            return wb_py_invalid("value mapping changed during registration");
        }
        wb_label *label = &field->values[field->value_count];
        PyObject *value = wb_py_uint(key, UINT64_MAX, &label->number)
            ? PyObject_GetItem(mapping, key) : NULL;
        Py_DECREF(key);
        if (value) {
            label->label = wb_py_copy_text(value);
            Py_DECREF(value);
        }
        if (!label->label) {
            Py_DECREF(iter);
            return false;
        }
        ++field->value_count;
    }
    Py_DECREF(iter);
    if (next < 0) return false;
    if (field->value_count != n) return wb_py_invalid("value mapping changed during registration");
    *remaining -= field->value_count;
    // The native validator requires strictly ascending unsigned label keys.
    qsort(field->values, field->value_count, sizeof(wb_label), wb_py_compare_labels);
    return true;
}

static bool wb_py_field(PyObject *obj, wb_field *field, uint32_t *labels_left)
{
    uint64_t id, group, severity;
    uint8_t kind;
    // Expert group and severity are ABI v1 indexes (NONE..DISSECTOR_BUG, NONE..ERROR).
    if (!wb_py_number_attr(obj, "id", UINT32_MAX, &id) ||
        !wb_py_enum_attr(obj, "type", wb_py_types, sizeof wb_py_types, &kind) ||
        !wb_py_enum_attr(obj, "display", wb_py_displays, sizeof wb_py_displays, &field->display) ||
        !wb_py_enum_attr(obj, "encoding", wb_py_encodings, sizeof wb_py_encodings, &field->encoding) ||
        !wb_py_number_attr(obj, "bitmask", UINT64_MAX, &field->bitmask) ||
        !wb_py_number_attr(obj, "group", 17, &group) ||
        !wb_py_number_attr(obj, "severity", 5, &severity)) return false;
    field->id = (uint32_t)id;
    field->kind = kind;
    field->group = (uint8_t)group;
    field->severity = (uint8_t)severity;
    if (!(field->name = wb_py_text_attr(obj, "name")) ||
        !(field->filter = wb_py_text_attr(obj, "filter")) ||
        !(field->blurb = wb_py_text_attr(obj, "blurb"))) return false;
    PyObject *mapping = PyObject_GetAttrString(obj, "values");
    if (!mapping) return false;
    bool ok = wb_py_labels(mapping, field, labels_left);
    Py_DECREF(mapping);
    return ok;
}

static bool wb_py_preference(PyObject *obj, wb_preference *pref)
{
    if (!wb_py_enum_attr(obj, "kind", wb_py_preferences, sizeof wb_py_preferences, &pref->kind) ||
        !(pref->name = wb_py_text_attr(obj, "name")) ||
        !(pref->title = wb_py_text_attr(obj, "title")) ||
        !(pref->description = wb_py_text_attr(obj, "description")) ||
        !(pref->table = wb_py_text_attr(obj, "table"))) return false;
    switch (pref->kind) {
    case WB_PREF_BOOL:
        return wb_py_bool_attr(obj, "default", &pref->enabled);
    case WB_PREF_STRING:
        // Native preference registration frees this initial string after EPAN copies it.
        pref->text = wb_py_text_attr(obj, "default");
        return pref->text != NULL;
    default: {
        uint64_t value;
        uint32_t limit = pref->kind == WB_PREF_PORT ? UINT16_MAX : UINT32_MAX;
        if (!wb_py_number_attr(obj, "default", limit, &value)) return false;
        pref->number = (uint32_t)value;
        return true;
    }
    }
}

// A non-null tuple denotes success, including the case of an empty array.
static void *wb_py_rows(PyObject *obj, const char *name, uint32_t limit, size_t width,
                        PyObject **rows, uint32_t *count)
{
    *rows = PyObject_GetAttrString(obj, name);
    if (!*rows) return NULL;
    uint32_t n;
    if (!wb_py_count(*rows, limit, &n)) {
        Py_CLEAR(*rows);
        return NULL;
    }
    if (!n) return NULL;
    void *array = calloc(n, width);
    if (!array) {
        Py_CLEAR(*rows);
        PyErr_NoMemory();
        return NULL;
    }
    *count = n;
    return array;
}

static bool wb_py_protocol(PyObject *obj, wb_protocol *p, uint32_t *tables_left,
                           uint32_t *heuristics_left)
{
    if (!(p->name = wb_py_text_attr(obj, "name")) ||
        !(p->short_name = wb_py_text_attr(obj, "short_name")) ||
        !(p->filter = wb_py_text_attr(obj, "filter")) ||
        !wb_py_bool_attr(obj, "stateful", &p->stateful)) return false;

    PyObject *rows;
    uint32_t labels_left = WB_MAX_FIELDS;
    p->fields = wb_py_rows(obj, "fields", WB_MAX_FIELDS, sizeof(wb_field), &rows, &p->field_count);
    if (!rows) return false;
    for (uint32_t i = 0; i < p->field_count; ++i) {
        if (!wb_py_field(PyTuple_GET_ITEM(rows, i), &p->fields[i], &labels_left)) goto fail;
    }
    Py_DECREF(rows);

    p->bindings = wb_py_rows(obj, "bindings", WB_MAX_FIELDS, sizeof(wb_binding), &rows, &p->binding_count);
    if (!rows) return false;
    for (uint32_t i = 0; i < p->binding_count; ++i) {
        PyObject *row = PyTuple_GET_ITEM(rows, i);
        wb_binding *b = &p->bindings[i];
        uint64_t number;
        if (!wb_py_enum_attr(row, "kind", wb_py_bindings, sizeof wb_py_bindings, &b->kind) ||
            !wb_py_number_attr(row, "uint", UINT32_MAX, &number) ||
            !(b->table = wb_py_text_attr(row, "table")) ||
            !(b->key = wb_py_text_attr(row, "string"))) goto fail;
        b->number = (uint32_t)number;
    }
    Py_DECREF(rows);

    p->tables = wb_py_rows(obj, "tables", *tables_left, sizeof(wb_table), &rows, &p->table_count);
    if (!rows) return false;
    *tables_left -= p->table_count;
    for (uint32_t i = 0; i < p->table_count; ++i) {
        PyObject *row = PyTuple_GET_ITEM(rows, i);
        wb_table *t = &p->tables[i];
        if (!wb_py_enum_attr(row, "kind", wb_py_bindings, 2, &t->kind) ||
            !(t->table = wb_py_text_attr(row, "table")) ||
            !(t->name = wb_py_text_attr(row, "name"))) goto fail;
    }
    Py_DECREF(rows);

    p->heuristics = wb_py_rows(obj, "heuristics", *heuristics_left, sizeof(wb_heuristic),
                               &rows, &p->heuristic_count);
    if (!rows) return false;
    *heuristics_left -= p->heuristic_count;
    for (uint32_t i = 0; i < p->heuristic_count; ++i) {
        PyObject *row = PyTuple_GET_ITEM(rows, i);
        wb_heuristic *h = &p->heuristics[i];
        if (!wb_py_bool_attr(row, "enabled", &h->enabled) ||
            !(h->parent = wb_py_text_attr(row, "parent")) ||
            !(h->name = wb_py_text_attr(row, "name"))) goto fail;
    }
    Py_DECREF(rows);

    p->preferences = wb_py_rows(obj, "preferences", WB_MAX_PREFERENCES, sizeof(wb_preference),
                                &rows, &p->preference_count);
    if (!rows) return false;
    for (uint32_t i = 0; i < p->preference_count; ++i) {
        if (!wb_py_preference(PyTuple_GET_ITEM(rows, i), &p->preferences[i])) goto fail;
    }
    Py_DECREF(rows);
    return true;
fail:
    Py_DECREF(rows);
    return false;
}

// Only for an unpublished snapshot. EPAN retains and mutates registered preferences.
static void wb_py_discard(wb_protocol *p)
{
    free(p->name);
    free(p->short_name);
    free(p->filter);
    for (uint32_t i = 0; i < p->field_count; ++i) {
        wb_field *f = &p->fields[i];
        free(f->name);
        free(f->filter);
        free(f->blurb);
        for (uint32_t j = 0; j < f->value_count; ++j) free(f->values[j].label);
        free(f->values);
    }
    free(p->fields);
    for (uint32_t i = 0; i < p->binding_count; ++i) {
        free(p->bindings[i].table);
        free(p->bindings[i].key);
    }
    free(p->bindings);
    for (uint32_t i = 0; i < p->table_count; ++i) {
        free(p->tables[i].table);
        free(p->tables[i].name);
    }
    free(p->tables);
    for (uint32_t i = 0; i < p->heuristic_count; ++i) {
        free(p->heuristics[i].parent);
        free(p->heuristics[i].name);
    }
    free(p->heuristics);
    for (uint32_t i = 0; i < p->preference_count; ++i) {
        wb_preference *pref = &p->preferences[i];
        free((void *)pref->name);
        free((void *)pref->title);
        free((void *)pref->description);
        free((void *)pref->table);
        free((void *)pref->text);
    }
    free(p->preferences);
}

int wb_py_registry(PyObject *specs, wb_registry *out)
{
    *out = (wb_registry){0};
    uint32_t n;
    if (!wb_py_count(specs, WB_MAX_PROTOCOLS, &n)) return -1;
    if (!n) {
        wb_py_invalid("empty protocol registry");
        return -1;
    }
    wb_protocol *protocols = calloc(n, sizeof(wb_protocol));
    if (!protocols) {
        PyErr_NoMemory();
        return -1;
    }
    uint32_t tables_left = WB_MAX_TABLES, heuristics_left = WB_MAX_HEURISTICS;
    for (uint32_t i = 0; i < n; ++i) {
        if (!wb_py_protocol(PyTuple_GET_ITEM(specs, i), &protocols[i], &tables_left, &heuristics_left)) {
            for (uint32_t j = 0; j <= i; ++j) wb_py_discard(&protocols[j]);
            free(protocols);
            return -1;
        }
    }
    *out = (wb_registry){.version = WB_ABI_VERSION, .count = n, .protocols = protocols};
    return 0;
}
