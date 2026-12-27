// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { key } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage } from '../shell/router.js';
import { tabDestination } from '../shell/workspace-tabs.js';

export function escapeHtml(value) {
  const node = document.createElement('span');
  node.textContent = String(value);
  return node.innerHTML;
}

export function simpleOperationExample(value) {
  const maximumObjectDepth = 4;
  const maximumObjectProperties = 64;
  const maximumTotalFields = 256;
  const maximumValues = 4096;
  const maximumStringBytes = 65_536;
  const textEncoder = new TextEncoder();
  const budget = { fields: 0, values: maximumValues };
  const validName = (name) => /^[A-Za-z0-9._-]{1,128}$/.test(name);
  const simpleValue = (item, objectDepth = 0, arrayDepth = 0) => {
    if (budget.values <= 0) return false;
    budget.values -= 1;
    if (item === null || typeof item === 'boolean') return true;
    if (typeof item === 'number') return Number.isFinite(item);
    if (typeof item === 'string') return textEncoder.encode(item).length <= maximumStringBytes;
    if (Array.isArray(item)) {
      return (
        arrayDepth < 2 &&
        item.length <= maximumValues &&
        item.every((entry) => simpleValue(entry, objectDepth, arrayDepth + 1))
      );
    }
    if (typeof item !== 'object' || objectDepth >= maximumObjectDepth) return false;
    const names = Object.keys(item);
    if (names.length > maximumObjectProperties || names.some((name) => !validName(name))) {
      return false;
    }
    budget.fields += names.length;
    return (
      budget.fields <= maximumTotalFields &&
      Object.values(item).every((entry) => simpleValue(entry, objectDepth + 1, 0))
    );
  };
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length > maximumObjectProperties ||
    Object.keys(value).some((name) => !validName(name))
  ) {
    return false;
  }
  budget.fields = Object.keys(value).length;
  return (
    budget.fields <= maximumTotalFields &&
    Object.values(value).every((item) => simpleValue(item, 0))
  );
}

export function humanizeField(value) {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function sanitizePluginComponentTree(value) {
  const limits = { nodes: 0 };
  const text = (value, label, maximum = 2048) => {
    if (typeof value !== 'string' || value.length > maximum) {
      throw new Error(`Plugin UI ${label} must be text under ${maximum} characters.`);
    }
    return value;
  };
  const operation = (value) => {
    if (typeof value !== 'string' || value.length > 128 || !/^[A-Za-z0-9._-]+$/.test(value)) {
      throw new Error('Plugin UI action has an invalid operation identifier.');
    }
    return value;
  };
  const fields = (value) => {
    if (!Array.isArray(value) || value.length > 24) {
      throw new Error('Plugin UI form has too many fields.');
    }
    const names = new Set();
    return value.map((field) => {
      if (!field || typeof field !== 'object' || Array.isArray(field)) {
        throw new Error('Plugin UI form field is invalid.');
      }
      const name = text(field.name, 'field name', 64);
      if (!/^[A-Za-z0-9._-]+$/.test(name) || names.has(name)) {
        throw new Error('Plugin UI form field name is invalid or repeated.');
      }
      names.add(name);
      const type = field.type || 'text';
      if (!['text', 'number', 'password', 'checkbox', 'select'].includes(type)) {
        throw new Error('Plugin UI form field type is unsupported.');
      }
      const fieldValue = field.value ?? (type === 'checkbox' ? false : '');
      if (
        type === 'number'
          ? typeof fieldValue !== 'number' || !Number.isFinite(fieldValue)
          : type === 'checkbox'
            ? typeof fieldValue !== 'boolean'
            : typeof fieldValue !== 'string' || fieldValue.length > 2048
      ) {
        throw new Error('Plugin UI form field default has the wrong type.');
      }
      let options = [];
      if (type === 'select') {
        if (
          !Array.isArray(field.options) ||
          field.options.length < 1 ||
          field.options.length > 32
        ) {
          throw new Error('Plugin UI select options are invalid.');
        }
        options = field.options.map((item) => {
          if (!item || typeof item !== 'object' || Array.isArray(item)) {
            throw new Error('Plugin UI select option is invalid.');
          }
          return {
            label: text(item.label, 'option label', 128),
            value: text(item.value, 'option value', 128),
          };
        });
        if (!options.some((item) => item.value === fieldValue)) {
          throw new Error('Plugin UI select default is not one of its options.');
        }
      }
      return {
        name,
        label: text(field.label || humanizeField(name), 'field label', 128),
        type,
        value: fieldValue,
        options,
      };
    });
  };
  const visit = (node, depth) => {
    limits.nodes += 1;
    if (limits.nodes > 256 || depth > 10) {
      throw new Error('Plugin UI component tree exceeds its size or nesting limit.');
    }
    if (!node || typeof node !== 'object' || Array.isArray(node)) {
      throw new Error('Plugin UI component is invalid.');
    }
    const children = (items) => {
      if (!Array.isArray(items) || items.length > 64) {
        throw new Error('Plugin UI component has too many children.');
      }
      return items.map((child) => visit(child, depth + 1));
    };
    switch (node.type) {
      case 'text':
        return {
          type: 'text',
          text: text(node.text, 'text'),
          tone: ['body', 'muted', 'title'].includes(node.tone) ? node.tone : 'body',
        };
      case 'badge':
        return {
          type: 'badge',
          text: text(node.text, 'badge text', 256),
          tone: ['neutral', 'success', 'warning', 'danger'].includes(node.tone)
            ? node.tone
            : 'neutral',
        };
      case 'card':
        return {
          type: 'card',
          title: node.title == null ? '' : text(node.title, 'card title', 256),
          children: children(node.children || []),
        };
      case 'stack':
        return {
          type: 'stack',
          direction: node.direction === 'horizontal' ? 'horizontal' : 'vertical',
          children: children(node.children || []),
        };
      case 'progress': {
        const maximum = node.max ?? 100;
        if (
          !Number.isFinite(node.value) ||
          !Number.isFinite(maximum) ||
          maximum <= 0 ||
          node.value < 0
        ) {
          throw new Error('Plugin UI progress values are invalid.');
        }
        return {
          type: 'progress',
          label: node.label == null ? '' : text(node.label, 'progress label', 256),
          value: Math.min(node.value, maximum),
          max: maximum,
        };
      }
      case 'table': {
        if (
          !Array.isArray(node.columns) ||
          !node.columns.length ||
          node.columns.length > 12 ||
          !Array.isArray(node.rows) ||
          node.rows.length > 100
        ) {
          throw new Error('Plugin UI table dimensions are invalid.');
        }
        const columns = node.columns.map((column) => text(column, 'table heading', 128));
        const rows = node.rows.map((row) => {
          if (!Array.isArray(row) || row.length !== columns.length)
            throw new Error('Plugin UI table row does not match its columns.');
          return row.map((cell) => text(String(cell ?? ''), 'table cell', 512));
        });
        return { type: 'table', columns, rows };
      }
      case 'button': {
        const input = node.input ?? {};
        if (!simpleOperationExample(input))
          throw new Error('Plugin UI button input exceeds the bounded JSON operation contract.');
        return {
          type: 'button',
          label: text(node.label, 'button label', 128),
          operation: operation(node.operation),
          input,
        };
      }
      case 'form':
        return {
          type: 'form',
          title: node.title == null ? '' : text(node.title, 'form title', 256),
          submit_label: text(node.submit_label || 'Run', 'form submit label', 64),
          operation: operation(node.operation),
          fields: fields(node.fields),
        };
      case 'tabs': {
        if (!Array.isArray(node.items) || !node.items.length || node.items.length > 12) {
          throw new Error('Plugin UI tab count is invalid.');
        }
        return {
          type: 'tabs',
          items: node.items.map((item) => ({
            label: text(item.label, 'tab label', 128),
            children: children(item.children || []),
          })),
        };
      }
      default:
        throw new Error('Plugin UI component type is not supported.');
    }
  };
  return visit(value, 0);
}

export function renderPluginComponentTree(value, pluginId) {
  const renderId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  let pluginTabGroupSequence = 0;
  let pluginFormSequence = 0;
  const tree = sanitizePluginComponentTree(value);
  const renderChildren = (children, parent) =>
    children.forEach((child) => parent.append(render(child)));
  const actionFeedback = (node, parent, submit) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = submit ? 'ui-button ui-button--primary' : 'ui-button ui-button--secondary';
    button.textContent = submit ? node.submit_label : node.label;
    const feedback = document.createElement('div');
    feedback.className = 'plugin-component-feedback';
    feedback.setAttribute('role', 'status');
    feedback.setAttribute('aria-live', 'polite');
    button.onclick = async () => {
      button.disabled = true;
      feedback.textContent = 'Working…';
      try {
        const result = await pluginOperation(pluginId, node.operation, node.input);
        appendOperationResult(feedback, result, pluginId);
      } catch (error) {
        feedback.textContent = errorMessage(error, 'The plugin action failed.');
      } finally {
        button.disabled = false;
      }
    };
    parent.append(button, feedback);
  };
  const render = (node) => {
    if (node.type === 'text') {
      const element = document.createElement(node.tone === 'title' ? 'h3' : 'p');
      element.className = `plugin-component-text plugin-component-text--${node.tone}`;
      element.textContent = node.text;
      return element;
    }
    if (node.type === 'badge') {
      const element = document.createElement('span');
      element.className = `plugin-component-badge plugin-component-badge--${node.tone}`;
      element.textContent = node.text;
      return element;
    }
    if (node.type === 'card' || node.type === 'stack') {
      const element = document.createElement('section');
      element.className =
        node.type === 'card'
          ? 'plugin-component-card'
          : `plugin-component-stack plugin-component-stack--${node.direction}`;
      if (node.title) {
        const heading = document.createElement('h3');
        heading.textContent = node.title;
        element.append(heading);
      }
      renderChildren(node.children, element);
      return element;
    }
    if (node.type === 'progress') {
      const element = document.createElement('div');
      element.className = 'plugin-component-progress';
      if (node.label) {
        const label = document.createElement('span');
        label.textContent = node.label;
        element.append(label);
      }
      const progress = document.createElement('progress');
      progress.max = node.max;
      progress.value = node.value;
      progress.setAttribute('aria-label', node.label || 'Plugin progress');
      element.append(progress);
      return element;
    }
    if (node.type === 'table') {
      const table = document.createElement('table');
      table.className = 'plugin-component-table';
      const head = document.createElement('thead');
      const headerRow = document.createElement('tr');
      node.columns.forEach((column) => {
        const cell = document.createElement('th');
        cell.scope = 'col';
        cell.textContent = column;
        headerRow.append(cell);
      });
      head.append(headerRow);
      const body = document.createElement('tbody');
      node.rows.forEach((row) => {
        const tableRow = document.createElement('tr');
        row.forEach((value) => {
          const cell = document.createElement('td');
          cell.textContent = value;
          tableRow.append(cell);
        });
        body.append(tableRow);
      });
      table.append(head, body);
      return table;
    }
    if (node.type === 'button') {
      const container = document.createElement('div');
      actionFeedback(node, container, false);
      return container;
    }
    if (node.type === 'form') {
      const form = document.createElement('form');
      form.className = 'plugin-component-form';
      if (node.title) {
        const heading = document.createElement('h3');
        heading.textContent = node.title;
        form.append(heading);
      }
      const inputs = [];
      node.fields.forEach((field) => {
        const label = document.createElement('label');
        label.textContent = field.label;
        const input =
          field.type === 'select'
            ? document.createElement('select')
            : document.createElement('input');
        input.className = 'ui-field-control';
        if (field.type === 'select') {
          field.options.forEach((option) => {
            const choice = document.createElement('option');
            choice.value = option.value;
            choice.textContent = option.label;
            input.append(choice);
          });
          input.value = field.value;
        } else if (field.type === 'checkbox') {
          input.type = 'checkbox';
          input.checked = field.value;
        } else {
          input.type = field.type;
          input.value = String(field.value);
          if (field.type === 'number') input.step = 'any';
        }
        label.append(input);
        form.append(label);
        inputs.push({ field, input });
      });
      const submitHost = document.createElement('div');
      const button = document.createElement('button');
      button.type = 'submit';
      button.className = 'ui-button ui-button--primary';
      button.textContent = node.submit_label;
      const feedback = document.createElement('div');
      feedback.className = 'plugin-component-feedback';
      feedback.id = `plugin-form-feedback-${renderId}-${++pluginFormSequence}`;
      feedback.setAttribute('role', 'status');
      feedback.setAttribute('aria-live', 'polite');
      for (const { field, input: fieldInput } of inputs) {
        if (field.type !== 'number') continue;
        fieldInput.addEventListener('input', () => {
          if (
            fieldInput.value.trim() !== '' &&
            fieldInput.getAttribute('aria-describedby') === feedback.id
          ) {
            fieldInput.removeAttribute('aria-invalid');
            fieldInput.removeAttribute('aria-describedby');
            feedback.textContent = '';
          }
        });
      }
      submitHost.append(button, feedback);
      form.onsubmit = async (event) => {
        event.preventDefault();
        const emptyNumber = inputs.find(
          ({ field, input: fieldInput }) =>
            field.type === 'number' && fieldInput.value.trim() === '',
        );
        if (emptyNumber) {
          feedback.textContent = `Enter a number for ${emptyNumber.field.label}.`;
          emptyNumber.input.setAttribute('aria-invalid', 'true');
          emptyNumber.input.setAttribute('aria-describedby', feedback.id);
          emptyNumber.input.focus();
          return;
        }
        for (const { input: fieldInput } of inputs) {
          fieldInput.removeAttribute('aria-invalid');
          if (fieldInput.getAttribute('aria-describedby') === feedback.id) {
            fieldInput.removeAttribute('aria-describedby');
          }
        }
        feedback.textContent = '';
        const input = Object.fromEntries(
          inputs.map(({ field, input: fieldInput }) => [
            field.name,
            field.type === 'checkbox'
              ? fieldInput.checked
              : field.type === 'number'
                ? Number(fieldInput.value)
                : fieldInput.value,
          ]),
        );
        button.disabled = true;
        feedback.textContent = 'Working…';
        try {
          const result = await pluginOperation(pluginId, node.operation, input);
          appendOperationResult(feedback, result, pluginId);
        } catch (error) {
          feedback.textContent = errorMessage(error, 'The plugin action failed.');
        } finally {
          button.disabled = false;
        }
      };
      form.append(submitHost);
      return form;
    }
    const tabs = document.createElement('div');
    tabs.className = 'plugin-component-tabs';
    const tabButtons = document.createElement('div');
    tabButtons.setAttribute('role', 'tablist');
    tabButtons.setAttribute('aria-label', 'Plugin sections');
    if (typeof ui !== 'undefined') ui.wireTablistKeyboard?.(tabButtons);
    const panel = document.createElement('div');
    panel.className = 'plugin-component-tab-panel';
    const groupId = `${renderId}-${++pluginTabGroupSequence}`;
    panel.id = `plugin-tab-panel-${groupId}`;
    panel.setAttribute('role', 'tabpanel');
    panel.tabIndex = 0;
    const selectPluginTab = (index) => {
      const item = node.items[index];
      for (const [candidateIndex, candidate] of [...tabButtons.children].entries()) {
        const selected = candidateIndex === index;
        candidate.setAttribute('aria-selected', String(selected));
        candidate.tabIndex = selected ? 0 : -1;
      }
      panel.setAttribute('aria-labelledby', `plugin-tab-${groupId}-${index}`);
      panel.replaceChildren();
      renderChildren(item.children, panel);
    };
    node.items.forEach((item, index) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ui-button ui-button--ghost';
      button.id = `plugin-tab-${groupId}-${index}`;
      button.setAttribute('aria-controls', panel.id);
      button.setAttribute('role', 'tab');
      button.setAttribute('aria-selected', String(index === 0));
      button.tabIndex = index === 0 ? 0 : -1;
      button.textContent = item.label;
      button.onclick = () => {
        selectPluginTab(index);
      };
      button.onkeydown = (event) => {
        const buttons = [...tabButtons.children];
        const destination = tabDestination(index, buttons.length, event.key);
        if (destination === undefined) return;
        event.preventDefault();
        selectPluginTab(destination);
        buttons[destination].focus();
      };
      tabButtons.append(button);
    });
    if (node.items.length) selectPluginTab(0);
    tabs.append(tabButtons, panel);
    return tabs;
  };
  return render(tree);
}

export function appendOperationResult(target, result, pluginId) {
  if (result && typeof result === 'object' && !Array.isArray(result) && result.component_tree) {
    try {
      target.replaceChildren(renderPluginComponentTree(result.component_tree, pluginId));
    } catch (error) {
      target.textContent = errorMessage(error, 'The plugin returned an invalid UI component tree.');
    }
    return;
  }
  const resultCard = document.createElement('div');
  resultCard.className = 'operation-result';
  if (Array.isArray(result)) {
    resultCard.textContent = `${result.length} ${result.length === 1 ? 'item' : 'items'} updated.`;
  } else if (result && typeof result === 'object') {
    const values = Object.entries(result)
      .filter(
        ([, value]) => value === null || ['string', 'number', 'boolean'].includes(typeof value),
      )
      .slice(0, 6);
    if (!values.length) {
      resultCard.textContent = 'Changes saved successfully.';
    } else {
      for (const [key, value] of values) {
        const row = document.createElement('div');
        const label = document.createElement('span');
        label.textContent = humanizeField(key);
        const valueNode = document.createElement('strong');
        valueNode.textContent = value == null ? 'Not set' : String(value);
        row.append(label, valueNode);
        resultCard.append(row);
      }
    }
  } else {
    resultCard.textContent = result == null ? 'Changes saved successfully.' : String(result);
  }
  target.replaceChildren(resultCard);
}
