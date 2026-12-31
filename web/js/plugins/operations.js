// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { key } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { appendOperationResult, humanizeField, simpleOperationExample } from './components.js';
import { renderPluginWorkspace } from './workspace.js';
import { errorMessage, toast } from '../shell/router.js';

export function pluginOperationSchemaFields(schema) {
  if (
    !schema ||
    typeof schema !== 'object' ||
    Array.isArray(schema) ||
    schema.type !== 'object' ||
    schema.additionalProperties !== false ||
    !schema.properties ||
    typeof schema.properties !== 'object' ||
    Array.isArray(schema.properties) ||
    Object.keys(schema.properties).length > 64 ||
    Object.keys(schema).some(
      (key) =>
        ![
          'type',
          'additionalProperties',
          'properties',
          'required',
          'title',
          'description',
          '$id',
          '$schema',
        ].includes(key),
    ) ||
    (schema.required !== undefined &&
      (!Array.isArray(schema.required) || schema.required.some((name) => typeof name !== 'string')))
  ) {
    throw new Error('This plugin declares an unsupported input schema.');
  }
  let totalFields = 0;
  const parseProperties = (objectSchema, objectDepth) => {
    const properties = objectSchema.properties;
    if (Object.keys(properties).length > 64) {
      throw new Error('This plugin input object declares too many fields.');
    }
    const required = new Set(Array.isArray(objectSchema.required) ? objectSchema.required : []);
    if ([...required].some((name) => !Object.hasOwn(properties, name))) {
      throw new Error('This plugin declares a required field that does not exist.');
    }
    totalFields += Object.keys(properties).length;
    if (totalFields > 256) throw new Error('This plugin declares too many input fields.');
    return Object.entries(properties).map(([name, property]) => {
      if (
        !/^[A-Za-z0-9._-]{1,128}$/.test(name) ||
        !property ||
        typeof property !== 'object' ||
        Array.isArray(property)
      ) {
        throw new Error('This plugin declares an invalid input field.');
      }
      const type = property.type;
      const allowedKeys =
        type === 'object'
          ? ['type', 'title', 'description', 'additionalProperties', 'required', 'properties']
          : type === 'array'
            ? ['type', 'title', 'description', 'items']
            : ['type', 'title', 'description', 'format', 'enum'];
      if (Object.keys(property).some((key) => !allowedKeys.includes(key))) {
        throw new Error('This plugin declares an unsupported input field keyword.');
      }
      let itemType = null;
      let itemOptions = null;
      let itemChildren = null;
      let nestedItemType = null;
      let nestedItemOptions = null;
      let nestedItemFormat = null;
      let options = null;
      let children = null;
      if (type === 'object') {
        if (
          objectDepth >= 4 ||
          property.additionalProperties !== false ||
          !property.properties ||
          typeof property.properties !== 'object' ||
          Array.isArray(property.properties) ||
          Object.keys(property).some(
            (key) =>
              ![
                'type',
                'title',
                'description',
                'additionalProperties',
                'required',
                'properties',
              ].includes(key),
          )
        ) {
          throw new Error(
            'This plugin declares an unsupported object field or exceeds the nesting limit.',
          );
        }
        children = parseProperties(property, objectDepth + 1);
      } else if (type === 'array') {
        if (
          !property.items ||
          typeof property.items !== 'object' ||
          Array.isArray(property.items)
        ) {
          throw new Error('This plugin declares an unsupported array item schema.');
        }
        itemType = property.items?.type;
        if (Object.hasOwn(property, 'enum')) {
          throw new Error('This plugin declares unsupported array enum values.');
        }
        if (itemType === 'array') {
          const nestedItems = property.items.items;
          if (
            Object.keys(property.items).some((key) => !['type', 'items'].includes(key)) ||
            !nestedItems ||
            typeof nestedItems !== 'object' ||
            Array.isArray(nestedItems)
          ) {
            throw new Error('This plugin declares an unsupported nested array field.');
          }
          nestedItemType = nestedItems.type;
          if (
            !['string', 'boolean', 'integer', 'number'].includes(nestedItemType) ||
            Object.keys(nestedItems).some((key) => !['type', 'enum', 'format'].includes(key))
          ) {
            throw new Error('Nested plugin arrays must contain primitive values.');
          }
          if (Object.hasOwn(nestedItems, 'enum')) {
            nestedItemOptions = nestedItems.enum;
            if (
              nestedItemType !== 'string' ||
              !Array.isArray(nestedItemOptions) ||
              nestedItemOptions.length < 1 ||
              nestedItemOptions.length > 32 ||
              nestedItemOptions.some(
                (value) =>
                  typeof value !== 'string' ||
                  value.length < 1 ||
                  value.length > 128 ||
                  (nestedItems.format === 'char' && Array.from(value).length !== 1),
              ) ||
              new Set(nestedItemOptions).size !== nestedItemOptions.length
            ) {
              throw new Error('This plugin declares invalid nested array enum options.');
            }
          }
          if (
            Object.hasOwn(nestedItems, 'format') &&
            !(
              (nestedItemType === 'string' && nestedItems.format === 'char') ||
              (nestedItemType === 'integer' &&
                ['int8', 'int16', 'int32', 'int64', 'uint8', 'uint16', 'uint32', 'uint64'].includes(
                  nestedItems.format,
                )) ||
              (nestedItemType === 'number' && nestedItems.format === 'float32')
            )
          ) {
            throw new Error('This plugin declares an unsupported nested item format.');
          }
          nestedItemFormat = nestedItems.format ?? null;
        } else if (itemType === 'object') {
          if (
            objectDepth >= 4 ||
            property.items.additionalProperties !== false ||
            !property.items.properties ||
            typeof property.items.properties !== 'object' ||
            Array.isArray(property.items.properties) ||
            Object.keys(property.items).some(
              (key) =>
                ![
                  'type',
                  'title',
                  'description',
                  'additionalProperties',
                  'required',
                  'properties',
                ].includes(key),
            )
          ) {
            throw new Error('This plugin declares an unsupported array object item.');
          }
          itemChildren = parseProperties(property.items, objectDepth + 1);
        } else if (
          !['string', 'boolean', 'integer', 'number'].includes(itemType) ||
          Object.keys(property.items).some((key) => !['type', 'enum'].includes(key))
        ) {
          throw new Error('This plugin declares an unsupported array field.');
        }
        if (Object.hasOwn(property.items, 'enum')) {
          itemOptions = property.items.enum;
          if (
            itemType !== 'string' ||
            !Array.isArray(itemOptions) ||
            itemOptions.length < 1 ||
            itemOptions.length > 32 ||
            itemOptions.some(
              (value) => typeof value !== 'string' || value.length < 1 || value.length > 128,
            ) ||
            new Set(itemOptions).size !== itemOptions.length
          ) {
            throw new Error('This plugin declares invalid array enum options.');
          }
        }
      } else if (type === 'string' && Object.hasOwn(property, 'enum')) {
        options = property.enum;
        if (
          !Array.isArray(options) ||
          options.length < 1 ||
          options.length > 32 ||
          options.some(
            (value) => typeof value !== 'string' || value.length < 1 || value.length > 128,
          ) ||
          new Set(options).size !== options.length
        ) {
          throw new Error('This plugin declares invalid string enum options.');
        }
      } else if (!['string', 'boolean', 'integer', 'number'].includes(type)) {
        throw new Error('This plugin declares an unsupported input field type.');
      }
      if (Object.hasOwn(property, 'enum') && type !== 'string') {
        throw new Error('This plugin declares an enum for a non-string field.');
      }
      if (
        Object.hasOwn(property, 'format') &&
        (type !== 'integer' ||
          !['int8', 'int16', 'int32', 'int64', 'uint8', 'uint16', 'uint32', 'uint64'].includes(
            property.format,
          ))
      ) {
        throw new Error('This plugin declares an unsupported integer format.');
      }
      return {
        name,
        type,
        itemType,
        itemOptions,
        itemChildren,
        nestedItemType,
        nestedItemOptions,
        nestedItemFormat,
        options,
        children,
        required: required.has(name),
        description: typeof property.description === 'string' ? property.description : '',
      };
    });
  };
  return parseProperties(schema, 0);
}

export function renderSchemaOperationEditor(pluginId, operation, editor, feedback, form, submit) {
  let schemaFields;
  try {
    schemaFields = pluginOperationSchemaFields(operation.input_schema);
  } catch (error) {
    editor.append(
      ui.alert(errorMessage(error, 'The plugin input schema is invalid.'), { variant: 'danger' }),
    );
    return;
  }

  const examples = simpleOperationExample(operation.input_example ?? {})
    ? (operation.input_example ?? {})
    : {};
  const renderFields = (descriptors, exampleObject, parent) => {
    const fields = [];
    for (const field of descriptors) {
      const example = exampleObject[field.name];
      if (field.type === 'object') {
        const group = document.createElement('fieldset');
        group.className = 'ui-field ui-object-group';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        group.append(legend);
        let includeInput = null;
        if (!field.required) {
          const includeLabel = document.createElement('label');
          includeLabel.className = 'check-label';
          includeInput = document.createElement('input');
          includeInput.type = 'checkbox';
          includeInput.checked = example !== undefined && example !== null;
          includeLabel.append(includeInput, document.createTextNode('Include'));
          group.append(includeLabel);
        }
        const nestedExample =
          example && typeof example === 'object' && !Array.isArray(example) ? example : {};
        const nestedFields = renderFields(field.children, nestedExample, group);
        const toggleChildren = () => {
          const setDisabled = (items, disabled) => {
            for (const item of items) {
              if (item.input) item.input.disabled = disabled;
              if (item.choiceInputs)
                item.choiceInputs.forEach((choice) => {
                  choice.disabled = disabled;
                });
              if (item.includeInput) item.includeInput.disabled = disabled;
              if (item.fields) setDisabled(item.fields, disabled);
              if (item.itemGroups) {
                for (const entry of item.itemGroups) {
                  entry.remove.disabled = disabled;
                  if (entry.add) entry.add.disabled = disabled;
                  if (entry.inputs) entry.inputs.forEach((input) => (input.disabled = disabled));
                  if (entry.valueRemovals)
                    entry.valueRemovals.forEach((remove) => (remove.disabled = disabled));
                  setDisabled(entry.fields, disabled);
                }
              }
            }
          };
          setDisabled(nestedFields, !includeInput.checked);
        };
        if (includeInput) {
          includeInput.onchange = toggleChildren;
          toggleChildren();
        }
        parent.append(group);
        fields.push({ ...field, fields: nestedFields, includeInput });
        continue;
      }
      const nestedValueMatches = (item) => {
        if (field.nestedItemOptions) {
          return (
            typeof item === 'string' &&
            field.nestedItemOptions.includes(item) &&
            (field.nestedItemFormat !== 'char' || Array.from(item).length === 1)
          );
        }
        if (field.nestedItemType === 'string') {
          return (
            typeof item === 'string' &&
            (field.nestedItemFormat !== 'char' || Array.from(item).length === 1)
          );
        }
        if (field.nestedItemType === 'boolean') return typeof item === 'boolean';
        if (field.nestedItemType === 'integer') {
          if (!Number.isSafeInteger(item)) return false;
          const limits = {
            int8: [-128, 127],
            int16: [-32768, 32767],
            int32: [-2147483648, 2147483647],
            uint8: [0, 255],
            uint16: [0, 65535],
            uint32: [0, 4294967295],
          }[field.nestedItemFormat];
          return !limits || (item >= limits[0] && item <= limits[1]);
        }
        return (
          typeof item === 'number' &&
          Number.isFinite(item) &&
          (field.nestedItemFormat !== 'float32' || Math.abs(item) <= 3.4028234663852886e38)
        );
      };
      const validExample = field.options
        ? typeof example === 'string' && field.options.includes(example)
        : field.type === 'string'
          ? typeof example === 'string'
          : field.type === 'boolean'
            ? typeof example === 'boolean'
            : field.type === 'integer'
              ? Number.isSafeInteger(example)
              : field.type === 'number'
                ? typeof example === 'number' && Number.isFinite(example)
                : Array.isArray(example) &&
                  (field.itemType === 'array'
                    ? example.every((list) => Array.isArray(list) && list.every(nestedValueMatches))
                    : field.itemChildren
                      ? example.every(
                          (item) => item && typeof item === 'object' && !Array.isArray(item),
                        )
                      : example.every((item) =>
                          field.itemOptions
                            ? typeof item === 'string' && field.itemOptions.includes(item)
                            : field.itemType === 'string'
                              ? typeof item === 'string'
                              : field.itemType === 'boolean'
                                ? typeof item === 'boolean'
                                : field.itemType === 'integer'
                                  ? Number.isSafeInteger(item)
                                  : typeof item === 'number' && Number.isFinite(item),
                        ));
      const initial =
        Object.hasOwn(exampleObject, field.name) && validExample ? example : undefined;
      let input;
      let choiceInputs = null;
      if (field.type === 'array' && field.itemType === 'array') {
        const group = document.createElement('fieldset');
        group.className = 'ui-field ui-nested-array';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        group.append(legend);
        const rows = document.createElement('div');
        rows.className = 'ui-object-array-items';
        const itemGroups = [];
        const maxValues = 4096;
        const totalValues = () =>
          itemGroups.reduce((total, entry) => total + entry.inputs.length, 0);
        const totalNodes = () => itemGroups.length + totalValues();
        const addList = document.createElement('button');
        addList.type = 'button';
        addList.className = 'ui-button ui-button--secondary ui-button--small';
        addList.textContent = 'Add list';
        addList.onclick = () => addNestedList();
        const updateLimits = () => {
          const atLimit = totalNodes() >= maxValues;
          addList.disabled = atLimit;
          itemGroups.forEach((entry) => {
            entry.add.disabled = atLimit;
            entry.add.setAttribute('aria-disabled', String(atLimit));
          });
          addList.setAttribute('aria-disabled', String(addList.disabled));
        };
        const createScalarInput = (value) => {
          if (field.nestedItemOptions) {
            const select = document.createElement('select');
            const empty = document.createElement('option');
            empty.value = '';
            empty.textContent = 'Select a value';
            select.append(empty);
            for (const optionValue of field.nestedItemOptions) {
              const option = document.createElement('option');
              option.value = optionValue;
              option.textContent = optionValue;
              select.append(option);
            }
            select.value = typeof value === 'string' ? value : '';
            select.required = true;
            return select;
          }
          const control = document.createElement('input');
          control.type =
            field.nestedItemType === 'boolean'
              ? 'checkbox'
              : field.nestedItemType === 'string'
                ? 'text'
                : 'number';
          if (control.type === 'checkbox') {
            control.checked = typeof value === 'boolean' ? value : false;
          } else {
            control.value = value === undefined ? '' : String(value);
            control.required = field.nestedItemType !== 'string';
            if (field.nestedItemFormat === 'char') control.maxLength = 2;
            control.step = field.nestedItemType === 'integer' ? '1' : 'any';
            const numericLimits = {
              int8: [-128, 127],
              int16: [-32768, 32767],
              int32: [-2147483648, 2147483647],
              uint8: [0, 255],
              uint16: [0, 65535],
              uint32: [0, 4294967295],
            }[field.nestedItemFormat];
            if (numericLimits) {
              control.min = String(numericLimits[0]);
              control.max = String(numericLimits[1]);
            }
          }
          return control;
        };
        const addNestedList = (values = []) => {
          if (totalNodes() >= maxValues) return;
          const row = document.createElement('fieldset');
          row.className = 'ui-field ui-object-group ui-object-array-item';
          const rowLegend = document.createElement('legend');
          const remove = document.createElement('button');
          remove.type = 'button';
          remove.className = 'ui-button ui-button--secondary ui-button--small';
          const inputs = [];
          const entry = { row, legend: rowLegend, remove, inputs, valueRemovals: [], add: null };
          itemGroups.push(entry);
          const labelList = () =>
            `${humanizeField(field.name)} list ${itemGroups.indexOf(entry) + 1}`;
          rowLegend.textContent = labelList();
          remove.textContent = 'Remove list';
          remove.setAttribute('aria-label', `Remove ${labelList()}`);
          rowLegend.append(' ', remove);
          row.append(rowLegend);
          const valuesElement = document.createElement('div');
          valuesElement.className = 'ui-object-array-items';
          const addValue = (value) => {
            if (totalNodes() >= maxValues) return;
            const valueRow = document.createElement('div');
            valueRow.className = 'ui-field';
            const itemLabel = document.createElement('label');
            itemLabel.className = 'ui-field';
            itemLabel.append(
              document.createTextNode(`${humanizeField(field.name)} value ${inputs.length + 1}`),
            );
            const control = createScalarInput(value);
            control.name = `${field.name}[]`;
            control.className = 'ui-field-control';
            itemLabel.append(control);
            const removeValue = document.createElement('button');
            removeValue.type = 'button';
            removeValue.className = 'ui-button ui-button--secondary ui-button--small';
            removeValue.textContent = 'Remove item';
            removeValue.setAttribute(
              'aria-label',
              `Remove value ${inputs.length + 1} from ${labelList()}`,
            );
            removeValue.onclick = () => {
              const index = inputs.indexOf(control);
              if (index >= 0) inputs.splice(index, 1);
              const removeIndex = entry.valueRemovals.indexOf(removeValue);
              if (removeIndex >= 0) entry.valueRemovals.splice(removeIndex, 1);
              valueRow.remove();
              inputs.forEach((_input, itemIndex) => {
                const itemName = `${humanizeField(field.name)} value ${itemIndex + 1}`;
                const inputLabel = inputs[itemIndex].parentNode;
                if (inputLabel?.firstChild?.nodeType === 3)
                  inputLabel.firstChild.textContent = itemName;
                entry.valueRemovals[itemIndex]?.setAttribute(
                  'aria-label',
                  `Remove value ${itemIndex + 1} from ${labelList()}`,
                );
              });
              updateLimits();
            };
            valueRow.append(itemLabel, removeValue);
            valuesElement.append(valueRow);
            inputs.push(control);
            entry.valueRemovals.push(removeValue);
            updateLimits();
          };
          const add = document.createElement('button');
          add.type = 'button';
          add.className = 'ui-button ui-button--secondary ui-button--small';
          add.textContent = 'Add item';
          add.setAttribute('aria-label', `Add item to ${labelList()}`);
          add.onclick = () => addValue();
          entry.add = add;
          values.forEach((value) => addValue(value));
          remove.onclick = () => {
            row.remove();
            const index = itemGroups.indexOf(entry);
            if (index >= 0) itemGroups.splice(index, 1);
            itemGroups.forEach((item, itemIndex) => {
              const listName = `${humanizeField(field.name)} list ${itemIndex + 1}`;
              item.legend.replaceChildren(document.createTextNode(listName + ' '), item.remove);
              item.remove.setAttribute('aria-label', `Remove ${listName}`);
              item.add.setAttribute('aria-label', `Add item to ${listName}`);
            });
            updateLimits();
          };
          row.append(valuesElement, add);
          rows.append(row);
          updateLimits();
        };
        if (Array.isArray(initial)) initial.forEach((values) => addNestedList(values));
        if (field.description) {
          const hint = document.createElement('span');
          hint.className = 'hint';
          hint.textContent = field.description;
          group.append(rows, addList, hint);
        } else {
          group.append(rows, addList);
        }
        parent.append(group);
        fields.push({ ...field, input: addList, itemGroups });
        continue;
      }
      if (field.type === 'array' && field.itemChildren) {
        const group = document.createElement('fieldset');
        group.className = 'ui-field ui-object-array';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        group.append(legend);
        const rows = document.createElement('div');
        rows.className = 'ui-object-array-items';
        const itemGroups = [];
        const addItem = (item = {}) => {
          const row = document.createElement('fieldset');
          row.className = 'ui-field ui-object-group ui-object-array-item';
          const rowLegend = document.createElement('legend');
          rowLegend.textContent = `${humanizeField(field.name)} ${itemGroups.length + 1}`;
          const remove = document.createElement('button');
          remove.type = 'button';
          remove.className = 'ui-button ui-button--secondary ui-button--small';
          remove.textContent = 'Remove';
          remove.setAttribute(
            'aria-label',
            `Remove ${humanizeField(field.name)} ${itemGroups.length + 1}`,
          );
          rowLegend.append(' ', remove);
          row.append(rowLegend);
          const itemFields = renderFields(field.itemChildren, item, row);
          remove.onclick = () => {
            const index = itemGroups.findIndex((entry) => entry.row === row);
            if (index >= 0) itemGroups.splice(index, 1);
            row.remove();
            itemGroups.forEach((entry, itemIndex) => {
              entry.legend.replaceChildren(
                document.createTextNode(`${humanizeField(field.name)} ${itemIndex + 1} `),
                entry.remove,
              );
              entry.remove.setAttribute(
                'aria-label',
                `Remove ${humanizeField(field.name)} ${itemIndex + 1}`,
              );
            });
          };
          rows.append(row);
          itemGroups.push({ row, legend: rowLegend, remove, fields: itemFields });
        };
        if (Array.isArray(initial)) initial.forEach((item) => addItem(item));
        const add = document.createElement('button');
        add.type = 'button';
        add.className = 'ui-button ui-button--secondary ui-button--small';
        add.textContent = `Add ${humanizeField(field.name).replace(/s$/i, '')}`;
        add.onclick = () => addItem();
        group.append(rows, add);
        if (field.description) {
          const hint = document.createElement('span');
          hint.className = 'hint';
          hint.textContent = field.description;
          group.append(hint);
        }
        parent.append(group);
        fields.push({ ...field, input: add, itemGroups });
        continue;
      }
      if (field.type === 'array' && field.itemOptions) {
        input = document.createElement('fieldset');
        input.className = 'ui-field ui-enum-array';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        input.append(legend);
        choiceInputs = field.itemOptions.map((value) => {
          const label = document.createElement('label');
          label.className = 'check-label';
          const checkbox = document.createElement('input');
          checkbox.type = 'checkbox';
          checkbox.name = field.name;
          checkbox.value = value;
          checkbox.checked = Array.isArray(initial) && initial.includes(value);
          label.append(checkbox, document.createTextNode(value));
          input.append(label);
          return checkbox;
        });
        if (field.description) {
          const hint = document.createElement('span');
          hint.className = 'hint';
          hint.textContent = field.description;
          input.append(hint);
        }
        parent.append(input);
        fields.push({ ...field, input, choiceInputs });
        continue;
      }
      if (field.options) {
        input = document.createElement('select');
        if (!field.required) {
          const option = document.createElement('option');
          option.value = '';
          option.textContent = 'Not set';
          input.append(option);
        }
        for (const value of field.options) {
          const option = document.createElement('option');
          option.value = value;
          option.textContent = value;
          input.append(option);
        }
        input.value = typeof initial === 'string' ? initial : '';
      } else if (field.type === 'boolean' && field.required) {
        input = document.createElement('input');
        input.type = 'checkbox';
        input.checked = typeof initial === 'boolean' ? initial : false;
      } else if (field.type === 'boolean') {
        input = document.createElement('select');
        for (const [value, label] of [
          ['', 'Not set'],
          ['true', 'Enabled'],
          ['false', 'Disabled'],
        ]) {
          const option = document.createElement('option');
          option.value = value;
          option.textContent = label;
          input.append(option);
        }
        input.value = typeof initial === 'boolean' ? String(initial) : '';
      } else if (field.type === 'array') {
        input = document.createElement('textarea');
        input.rows = 3;
        input.value = initial === undefined ? '' : JSON.stringify(initial, null, 2);
        input.placeholder = '["value"]';
      } else {
        input = document.createElement('input');
        input.type =
          field.type === 'string' && /(password|secret|token|api_?key)$/i.test(field.name)
            ? 'password'
            : field.type === 'string'
              ? 'text'
              : 'number';
        input.step = field.type === 'integer' ? '1' : 'any';
        const initialText = initial === undefined ? '' : String(initial);
        if (
          field.type === 'string' &&
          (/^(example[-_.@]|tailscale-dns-client-secret)/i.test(initialText) ||
            initialText === 'example.com')
        ) {
          input.value = '';
          input.placeholder = initialText;
        } else {
          input.value = initialText;
        }
      }
      input.name = field.name;
      input.className = 'ui-field-control';
      input.required = field.required && field.type !== 'boolean';
      const label = document.createElement('label');
      label.className = 'ui-field';
      label.append(document.createTextNode(humanizeField(field.name)));
      label.append(input);
      if (
        field.type === 'string' &&
        /^(path|mount_path|storage_root|source_path|target_path|root_path|destination)$/i.test(
          field.name,
        )
      ) {
        ui.attachPathPicker?.(input, {
          mode: 'folder',
          title: `Select ${humanizeField(field.name)}`,
        });
      }
      if (field.description) {
        const hint = document.createElement('span');
        hint.className = 'hint';
        hint.textContent = field.description;
        label.append(hint);
      }
      parent.append(label);
      fields.push({ ...field, input });
    }
    return fields;
  };
  const fields = renderFields(schemaFields, examples, form);

  form.onsubmit = async (event) => {
    event.preventDefault();
    const collectFields = (descriptors) => {
      const values = {};
      for (const field of descriptors) {
        if (field.type === 'object') {
          if (field.includeInput && !field.includeInput.checked) continue;
          values[field.name] = collectFields(field.fields);
          continue;
        }
        if (field.type === 'array' && field.itemChildren) {
          const value = field.itemGroups.map((item) => collectFields(item.fields));
          if (field.required || value.length) values[field.name] = value;
          continue;
        }
        if (field.type === 'array' && field.itemType === 'array') {
          const value = field.itemGroups.map((list) =>
            list.inputs.map((item) => {
              if (field.nestedItemOptions) {
                if (!field.nestedItemOptions.includes(item.value)) {
                  throw new Error(
                    `${humanizeField(field.name)} contains an invalid listed option.`,
                  );
                }
                return item.value;
              }
              if (field.nestedItemType === 'string') {
                if (
                  item.value.length > 65_536 ||
                  (field.nestedItemFormat === 'char' && Array.from(item.value).length !== 1)
                ) {
                  throw new Error(`${humanizeField(field.name)} contains an oversized string.`);
                }
                return item.value;
              }
              if (field.nestedItemType === 'boolean') return item.checked;
              const parsed = Number(item.value);
              const integerLimits = {
                int8: [-128, 127],
                int16: [-32768, 32767],
                int32: [-2147483648, 2147483647],
                uint8: [0, 255],
                uint16: [0, 65535],
                uint32: [0, 4294967295],
              }[field.nestedItemFormat];
              if (
                item.value.trim() === '' ||
                !Number.isFinite(parsed) ||
                (field.nestedItemType === 'integer' && !Number.isSafeInteger(parsed)) ||
                (integerLimits && (parsed < integerLimits[0] || parsed > integerLimits[1])) ||
                (field.nestedItemFormat === 'uint64' && parsed < 0) ||
                (field.nestedItemFormat === 'float32' && Math.abs(parsed) > 3.4028234663852886e38)
              ) {
                throw new Error(
                  `${humanizeField(field.name)} contains an invalid ${field.nestedItemType} value.`,
                );
              }
              return parsed;
            }),
          );
          const valueCount = value.reduce((total, list) => total + list.length, value.length);
          if (valueCount > 4096) {
            throw new Error(`${humanizeField(field.name)} exceeds the nested list item limit.`);
          }
          if (field.required || value.length) values[field.name] = value;
          continue;
        }
        if (field.type === 'array' && field.itemOptions) {
          const value = field.choiceInputs
            .filter((choice) => choice.checked)
            .map((choice) => choice.value);
          if (!value.every((item) => field.itemOptions.includes(item))) {
            throw new Error(`${humanizeField(field.name)} contains an invalid listed option.`);
          }
          if (field.required || value.length) values[field.name] = value;
          continue;
        }
        const raw = field.input.value;
        if (field.options) {
          if (raw === '' && !field.required) continue;
          if (!field.options.includes(raw)) {
            throw new Error(`${humanizeField(field.name)} must use one of its listed options.`);
          }
          values[field.name] = raw;
          continue;
        }
        if (field.type === 'boolean') {
          if (field.required) values[field.name] = field.input.checked;
          else if (raw !== '') values[field.name] = raw === 'true';
          continue;
        }
        if (field.type === 'array') {
          if (!raw.trim() && !field.required) continue;
          const value = JSON.parse(raw);
          if (!Array.isArray(value))
            throw new Error(`${humanizeField(field.name)} must be a JSON array.`);
          const matchesItemType = (item) =>
            field.itemType === 'string'
              ? typeof item === 'string'
              : field.itemType === 'boolean'
                ? typeof item === 'boolean'
                : field.itemType === 'integer'
                  ? Number.isSafeInteger(item)
                  : typeof item === 'number' && Number.isFinite(item);
          if (!value.every(matchesItemType)) {
            throw new Error(
              `${humanizeField(field.name)} contains an invalid ${field.itemType} value.`,
            );
          }
          values[field.name] = value;
          continue;
        }
        if ((field.type === 'integer' || field.type === 'number') && raw.trim() === '') {
          if (field.required) throw new Error(`Enter a number for ${humanizeField(field.name)}.`);
          continue;
        }
        if (field.type === 'string' && raw === '' && !field.required) continue;
        if (field.type === 'string') values[field.name] = raw;
        else {
          const value = Number(raw);
          if (
            !Number.isFinite(value) ||
            (field.type === 'integer' && !Number.isSafeInteger(value))
          ) {
            throw new Error(`${humanizeField(field.name)} must be a valid ${field.type}.`);
          }
          values[field.name] = value;
        }
      }
      return values;
    };
    try {
      const input = collectFields(fields);
      if (
        !window.confirm(
          `${operation.title}\n\nThis will send the requested action to ${pluginId}. Review the values before continuing.`,
        )
      ) {
        return;
      }
      const sensitiveFields = fields.filter(({ name }) =>
        /(password|secret|token|api_?key)$/i.test(name),
      );
      try {
        const result = await pluginOperation(pluginId, operation.id, input);
        appendOperationResult(feedback, result, pluginId);
        toast('Changes saved');
      } finally {
        // A plugin operation may accept a one-time credential for SecretStore. Do not leave it
        // visible or populated in the generated form after the value has been submitted.
        for (const field of sensitiveFields) {
          field.input.value = '';
          if (typeof input[field.name] === 'string') input[field.name] = '';
        }
      }
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'The action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    }
  };
  form.append(submit, feedback);
  editor.append(form);
}

export function renderCleanOperationEditor(
  pluginId,
  title,
  operation,
  target,
  { inline = false, initialValues = {} } = {},
) {
  if (!inline) target.replaceChildren();
  operation = {
    ...operation,
    input_example: {
      ...(simpleOperationExample(operation.input_example ?? {}) ? operation.input_example : {}),
      ...initialValues,
    },
  };
  const back = inline
    ? null
    : ui.button('Back', {
        variant: 'ghost',
        icon: 'arrowUp',
        onClick: () => renderPluginWorkspace(pluginId, title, target),
      });
  const editor = ui.card([], { className: 'plugin-operation-editor ui-animate-in' });
  const heading = document.createElement('h2');
  heading.textContent = operation.title;
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = operation.description;
  if (operation.input_schema) {
    const schemaForm = document.createElement('form');
    schemaForm.className = 'manager-form';
    const feedback = document.createElement('div');
    feedback.setAttribute('role', 'status');
    feedback.setAttribute('aria-live', 'polite');
    feedback.setAttribute('aria-atomic', 'true');
    const submit = ui.button('Run action', { variant: 'primary' });
    submit.type = 'submit';
    editor.append(heading, description);
    renderSchemaOperationEditor(pluginId, operation, editor, feedback, schemaForm, submit);
    target.append(...(back ? [back] : []), editor);
    return;
  }
  const example = operation.input_example ?? {};
  if (!simpleOperationExample(example)) {
    const notice = ui.alert(
      'This action needs a dedicated guided configuration screen. It is intentionally not exposed as a raw JSON editor.',
      { variant: 'info' },
    );
    editor.append(heading, description, notice);
    target.append(...(back ? [back] : []), editor);
    return;
  }
  const form = document.createElement('form');
  form.className = 'manager-form';
  const fields = [];
  for (const [name, initial] of Object.entries(example)) {
    const field = ui.textField(humanizeField(name), name, {
      type: /(password|secret|token|api_?key)$/i.test(name)
        ? 'password'
        : typeof initial === 'number'
          ? 'number'
          : 'text',
      value: initial == null ? '' : String(initial),
    });
    const input = field.querySelector('input');
    if (typeof initial === 'number') input.step = 'any';
    if (name.includes('url') || name === 'endpoint') input.inputMode = 'url';
    fields.push({ name, initial, input });
    form.append(field);
  }
  const feedback = document.createElement('div');
  feedback.setAttribute('role', 'status');
  feedback.setAttribute('aria-live', 'polite');
  feedback.setAttribute('aria-atomic', 'true');
  const submit = ui.button('Save changes', { variant: 'primary' });
  submit.textContent = 'Run action';
  submit.type = 'submit';
  form.append(submit, feedback);
  form.onsubmit = async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      const input = Object.fromEntries(
        fields.map(({ name, initial, input: field }) => [
          name,
          typeof initial === 'number'
            ? Number(field.value)
            : initial === null
              ? field.value || null
              : field.value,
        ]),
      );
      if (
        !window.confirm(
          `${operation.title}\n\nThis will send the requested action to ${pluginId}. Review the values before continuing.`,
        )
      ) {
        return;
      }
      const result = await pluginOperation(pluginId, operation.id, input);
      appendOperationResult(feedback, result, pluginId);
      toast('Changes saved');
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'The action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      submit.disabled = false;
    }
  };
  editor.append(heading, description, form);
  target.append(...(back ? [back] : []), editor);
}

export const luksRecoveryFlows = [
  {
    id: 'enroll_recovery_key',
    title: 'Add a recovery key',
    confirmation: (devicePath) => `ENROLL LUKS RECOVERY KEY ${devicePath}`,
    fields: [
      ['current_secret_key', 'Current key reference'],
      ['recovery_secret_key', 'Recovery key reference'],
    ],
    description:
      'Add a separately stored recovery credential while keeping the current key active.',
  },
  {
    id: 'rotate_recovery_key',
    title: 'Replace a recovery key',
    confirmation: (devicePath) => `ROTATE LUKS RECOVERY KEY ${devicePath}`,
    fields: [
      ['current_secret_key', 'Current key reference'],
      ['old_recovery_secret_key', 'Existing recovery key reference'],
      ['new_recovery_secret_key', 'Replacement recovery key reference'],
    ],
    description: 'Verify a replacement recovery credential before removing the previous one.',
  },
  {
    id: 'remove_recovery_key',
    title: 'Remove a recovery key',
    confirmation: (devicePath) => `REMOVE LUKS RECOVERY KEY ${devicePath}`,
    fields: [
      ['current_secret_key', 'Current key reference'],
      ['recovery_secret_key', 'Recovery key reference to remove'],
    ],
    description:
      'Remove the selected recovery credential after confirming the current key still works.',
  },
];
