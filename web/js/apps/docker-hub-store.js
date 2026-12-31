// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderAppsManager } from './manager.js';
import { pluginOperation, runtimePluginId } from './runtime.js';
import { managerTextField } from './stack-membership.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function renderDockerHubDiscovery(root) {
  const section = document.createElement('section');
  section.className = 'docker-hub-discovery ui-animate-in';
  const title = document.createElement('h2');
  title.textContent = 'Discover apps';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Docker Hub is the default source. Choose an image, pin its digest, then review its deployment before installing.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const queryField = managerTextField('Search Docker Hub', 'query', '', {
    required: false,
    type: 'search',
    placeholder: 'Search apps, images, or publishers…',
  });
  const query = queryField.querySelector('input');
  query.maxLength = 100;
  const search = document.createElement('button');
  search.type = 'submit';
  search.className = 'ui-button ui-button--primary';
  search.textContent = 'Search';
  const categories = document.createElement('nav');
  categories.className = 'docker-hub-categories';
  categories.setAttribute('aria-label', 'Browse app categories');
  const results = document.createElement('div');
  results.className = 'docker-hub-results';
  results.setAttribute('aria-label', 'Available applications');
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;
  const resultHeading = document.createElement('h3');
  resultHeading.className = 'docker-hub-results-heading';
  resultHeading.textContent = 'Recommended apps';
  form.append(queryField, search, categories, feedback, resultHeading, results);
  const selected = document.createElement('form');
  selected.className = 'manager-form docker-hub-selection';
  selected.hidden = true;
  const backToResults = document.createElement('button');
  backToResults.type = 'button';
  backToResults.className = 'ui-button ui-button--ghost';
  backToResults.classList.add('docker-hub-selection-back');
  backToResults.textContent = 'Back to catalog';
  backToResults.onclick = () => {
    selected.hidden = true;
    form.hidden = false;
  };
  const selectedHeading = document.createElement('h3');
  selectedHeading.className = 'docker-hub-selection-title';
  const selectedDetails = document.createElement('p');
  selectedDetails.className = 'hint docker-hub-selection-details';
  const tagField = managerTextField('Image tag', 'tag', 'latest', { required: true, type: 'text' });
  tagField.classList.add('docker-hub-tag-field');
  const tagInput = tagField.querySelector('input');
  tagInput.maxLength = 128;
  tagInput.pattern = '[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,127}';
  const tagList = document.createElement('datalist');
  tagList.id = `docker-hub-discovery-tags-${crypto.randomUUID()}`;
  tagInput.setAttribute('list', tagList.id);
  const loadTags = document.createElement('button');
  loadTags.type = 'button';
  loadTags.className = 'ui-button ui-button--ghost';
  loadTags.textContent = 'Load available tags';
  const tagStatus = document.createElement('p');
  tagStatus.className = 'hint';
  tagStatus.hidden = true;
  tagStatus.setAttribute('role', 'status');
  tagStatus.setAttribute('aria-live', 'polite');
  const tagTools = document.createElement('div');
  tagTools.className = 'docker-hub-tag-tools';
  tagTools.append(loadTags, tagStatus, tagList);
  const nameField = managerTextField('Catalog name', 'name', '', { required: true, type: 'text' });
  nameField.classList.add('docker-hub-name-field');
  const nameInput = nameField.querySelector('input');
  nameInput.maxLength = 128;
  const descriptionField = managerTextField('Description', 'description', '', { type: 'text' });
  descriptionField.classList.add('docker-hub-description-field');
  const descriptionInput = descriptionField.querySelector('input');
  descriptionInput.maxLength = 2048;
  const runtimeOptions = dockerHubRuntimeOptions(state.visiblePluginIds);
  const runtimeAvailable = runtimeOptions.length > 0;
  const runtimeField = ui.selectField('Container runtime', 'runtime', runtimeOptions, {
    value: runtimeOptions[0]?.[0] || '',
  });
  runtimeField.classList.add('docker-hub-runtime-field');
  const runtimeSelect = runtimeField.querySelector('select');
  runtimeSelect.required = true;
  if (!runtimeAvailable) {
    const unavailable = document.createElement('option');
    unavailable.value = '';
    unavailable.textContent = 'Install Docker or Podman first';
    unavailable.selected = true;
    runtimeSelect.append(unavailable);
    runtimeSelect.disabled = true;
  }
  const runtimeNotice = document.createElement('p');
  runtimeNotice.className = 'hint';
  runtimeNotice.classList.add('docker-hub-runtime-notice');
  runtimeNotice.textContent = runtimeAvailable
    ? ''
    : 'Install and enable Docker or Podman before adding this image to the Applications catalog.';
  runtimeNotice.hidden = runtimeAvailable;
  const resolve = document.createElement('button');
  resolve.type = 'button';
  resolve.className = 'ui-button ui-button--ghost';
  resolve.textContent = 'Resolve immutable digest';
  const pinResult = document.createElement('p');
  pinResult.className = 'hint docker-hub-pin-result';
  pinResult.hidden = true;
  pinResult.setAttribute('aria-live', 'polite');
  const save = document.createElement('button');
  save.type = 'submit';
  save.className = 'ui-button ui-button--primary';
  save.textContent = 'Add to catalog';
  save.disabled = true;
  const selectedFeedback = document.createElement('p');
  selectedFeedback.className = 'ui-alert ui-alert--danger';
  selectedFeedback.classList.add('docker-hub-selection-feedback');
  selectedFeedback.setAttribute('role', 'status');
  selectedFeedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions docker-hub-selection-actions';
  actions.append(resolve, save);
  selected.append(
    backToResults,
    selectedHeading,
    selectedDetails,
    tagField,
    nameField,
    tagTools,
    descriptionField,
    runtimeField,
    runtimeNotice,
    pinResult,
    selectedFeedback,
    actions,
  );

  let selectedRepository = '';
  let resolvedImage = '';
  let activeCategory = 'Featured';
  let searchRequestId = 0;
  let tagsRequestId = 0;
  let resolveRequestId = 0;
  const status = (target, message, isError = true) => {
    target.textContent = message;
    target.hidden = !message;
    target.classList.toggle('ui-alert--danger', isError);
    target.classList.toggle('ui-alert--success', !isError);
  };
  const categoryQueries = [
    ['Featured', ''],
    ['Media', 'media server'],
    ['Home automation', 'homeassistant'],
    ['Photos', 'immich'],
    ['Cloud', 'nextcloud'],
    ['Productivity', 'paperless-ngx'],
    ['Databases', 'postgres'],
    ['Monitoring', 'prometheus'],
  ];
  for (const [label, categoryQuery] of categoryQueries) {
    const category = ui.button(label, { variant: 'ghost' });
    category.type = 'button';
    category.setAttribute('aria-pressed', String(label === 'Featured'));
    category.onclick = () => {
      activeCategory = label;
      query.value = categoryQuery;
      for (const button of categories.querySelectorAll('button')) {
        button.setAttribute('aria-pressed', String(button === category));
      }
      resultHeading.textContent = label === 'Featured' ? 'Recommended apps' : `${label} apps`;
      form.requestSubmit();
    };
    categories.append(category);
  }
  query.addEventListener('input', () => {
    activeCategory = null;
    for (const button of categories.querySelectorAll('button')) {
      button.setAttribute('aria-pressed', 'false');
    }
  });
  const selectRepository = (item) => {
    tagsRequestId += 1;
    resolveRequestId += 1;
    resolve.disabled = false;
    loadTags.disabled = false;
    tagList.replaceChildren();
    tagStatus.textContent = '';
    tagStatus.hidden = true;
    selectedRepository = item.repository;
    resolvedImage = '';
    form.hidden = true;
    selected.hidden = false;
    selectedHeading.textContent = item.repository;
    selectedDetails.textContent = `${item.official ? 'Official image' : 'Community image'} · ${item.stars} stars${item.description ? ` · ${item.description}` : ''}`;
    nameInput.value = item.repository
      .split('/')
      .at(-1)
      .replace(/[^a-zA-Z0-9_-]/g, '-')
      .slice(0, 128);
    descriptionInput.value = item.description || '';
    pinResult.textContent = '';
    pinResult.hidden = true;
    save.disabled = true;
    status(selectedFeedback, '');
    tagInput.focus();
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    const searchText = query.value.trim();
    if (
      search.disabled ||
      (!searchText && activeCategory !== 'Featured') ||
      searchText.length > 100
    )
      return;
    const requestId = ++searchRequestId;
    tagsRequestId += 1;
    resolveRequestId += 1;
    selectedRepository = '';
    resolvedImage = '';
    selected.hidden = true;
    form.hidden = false;
    resolve.disabled = false;
    search.disabled = true;
    query.disabled = true;
    results.replaceChildren();
    status(feedback, 'Searching Docker Hub…', false);
    try {
      const queries =
        activeCategory === 'Featured'
          ? [
              'jellyfin',
              'immich',
              'nextcloud',
              'homeassistant',
              'vaultwarden',
              'paperless-ngx',
              'actualbudget',
              'adguardhome',
            ]
          : [searchText];
      const pages = await Promise.all(
        queries.map((searchQuery) =>
          pluginOperation('docker-hub.store', 'search', { query: searchQuery }),
        ),
      );
      const matches = [...new Map(pages.flat().map((item) => [item.repository, item])).values()]
        .sort((left, right) => right.stars - left.stars)
        .slice(0, 25);
      if (requestId !== searchRequestId) return;
      status(
        feedback,
        matches.length
          ? `${matches.length} image${matches.length === 1 ? '' : 's'} found.`
          : 'No matching images found.',
        false,
      );
      for (const item of matches) {
        const row = document.createElement('article');
        row.className = 'docker-hub-result';
        const details = document.createElement('div');
        const appIcon = document.createElement('div');
        appIcon.className = 'docker-hub-app-icon';
        appIcon.setAttribute('aria-hidden', 'true');
        appIcon.textContent = (item.repository.split('/').at(-1)?.[0] || 'A').toUpperCase();
        const repository = document.createElement('strong');
        repository.textContent = item.repository;
        const identity = document.createElement('div');
        identity.className = 'docker-hub-identity';
        identity.append(appIcon, repository);
        const publisher = document.createElement('span');
        publisher.className = 'docker-hub-publisher';
        publisher.textContent = item.official ? 'Official image' : 'Community image';
        const summary = document.createElement('span');
        summary.className = 'docker-hub-description';
        summary.textContent = item.description || 'No description provided by the publisher.';
        const popularity = document.createElement('span');
        popularity.className = 'docker-hub-popularity';
        popularity.textContent = `★ ${item.stars.toLocaleString()} stars`;
        details.append(identity, publisher, summary, popularity);
        const choose = document.createElement('button');
        choose.type = 'button';
        choose.className = 'ui-button ui-button--ghost';
        choose.textContent = 'View app';
        choose.setAttribute('aria-label', `Choose ${item.repository}`);
        choose.onclick = () => selectRepository(item);
        row.append(details, choose);
        results.append(row);
      }
      resultHeading.textContent =
        activeCategory === 'Featured' ? 'Recommended apps' : searchTextLabel(query.value);
    } catch (error) {
      if (requestId === searchRequestId) {
        status(feedback, errorMessage(error, 'Docker Hub search failed.'));
      }
    } finally {
      if (requestId === searchRequestId) {
        search.disabled = false;
        query.disabled = false;
      }
    }
  };
  loadTags.onclick = async () => {
    if (loadTags.disabled || !selectedRepository) return;
    const requestId = ++tagsRequestId;
    const repository = selectedRepository;
    loadTags.disabled = true;
    tagList.replaceChildren();
    tagStatus.textContent = `Loading recent tags for ${repository}…`;
    try {
      const tags = await pluginOperation('docker-hub.store', 'tags', { repository });
      if (requestId !== tagsRequestId || repository !== selectedRepository) return;
      if (!Array.isArray(tags) || tags.length > 25) {
        throw new Error('Docker Hub returned an invalid tag list.');
      }
      const options = tags.map((tag) => {
        if (
          typeof tag?.name !== 'string' ||
          !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(tag.name)
        ) {
          throw new Error('Docker Hub returned an invalid tag name.');
        }
        const option = document.createElement('option');
        option.value = tag.name;
        return option;
      });
      tagList.replaceChildren(...options);
      tagStatus.textContent = options.length
        ? `${options.length} recent tag${options.length === 1 ? '' : 's'} loaded. Choose one or enter a tag manually.`
        : 'No tags were returned. You can enter a tag manually.';
      tagStatus.hidden = false;
    } catch (error) {
      if (requestId === tagsRequestId) {
        tagStatus.textContent = errorMessage(error, 'Could not load Docker Hub tags.');
        tagStatus.hidden = false;
      }
    } finally {
      if (requestId === tagsRequestId) loadTags.disabled = false;
    }
  };
  tagInput.addEventListener('input', () => {
    resolveRequestId += 1;
    resolvedImage = '';
    pinResult.textContent = '';
    pinResult.hidden = true;
    save.disabled = true;
    resolve.disabled = false;
    status(selectedFeedback, '');
  });
  resolve.onclick = async () => {
    if (resolve.disabled || !selectedRepository || !selected.checkValidity()) {
      selected.reportValidity();
      return;
    }
    const requestId = ++resolveRequestId;
    const repository = selectedRepository;
    const tag = tagInput.value.trim();
    resolve.disabled = true;
    save.disabled = true;
    status(selectedFeedback, 'Resolving the selected tag to its image digest…', false);
    pinResult.textContent = '';
    pinResult.hidden = true;
    try {
      const result = await pluginOperation('docker-hub.store', 'resolve', {
        repository,
        tag,
      });
      if (
        requestId !== resolveRequestId ||
        repository !== selectedRepository ||
        tag !== tagInput.value.trim()
      ) {
        return;
      }
      if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(result.image)) {
        throw new Error('The provider did not return a valid immutable image digest.');
      }
      resolvedImage = result.image;
      pinResult.textContent = `Pinned image: ${resolvedImage}`;
      pinResult.hidden = false;
      status(
        selectedFeedback,
        'Tag resolved. Review the name and description, then add the pinned definition to the catalog.',
        false,
      );
      save.disabled = !runtimeAvailable;
    } catch (error) {
      if (requestId === resolveRequestId) {
        status(selectedFeedback, errorMessage(error, 'Could not resolve this Docker Hub tag.'));
      }
    } finally {
      if (requestId === resolveRequestId) resolve.disabled = false;
    }
  };
  selected.onsubmit = async (event) => {
    event.preventDefault();
    if (!resolvedImage || !selectedRepository || !selected.checkValidity()) {
      selected.reportValidity();
      return;
    }
    const name = nameInput.value.trim();
    const description = descriptionInput.value.trim();
    const runtime = String(new FormData(selected).get('runtime') || '');
    if (!runtimeAvailable || !runtime) {
      status(selectedFeedback, 'Install and enable Docker or Podman before adding this image.');
      return;
    }
    if (!name || name.length > 128 || description.length > 2048) return;
    const id = selectedRepository
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 128);
    if (
      !id ||
      !window.confirm(
        `Add ${name} to My apps pinned to ${resolvedImage}? You can review its deployment settings before installing it.`,
      )
    )
      return;
    save.disabled = true;
    status(selectedFeedback, 'Checking catalog access…', false);
    try {
      const candidate = {
        manifest_version: 1,
        id,
        name,
        runtime,
        description,
        package: { format_version: 1, image: resolvedImage },
      };
      const currentCatalog = await pluginOperation('apps.core', 'list_catalog', {});
      if (currentCatalog.some((entry) => entry.id === id)) {
        throw new Error(
          'A catalog entry already uses this ID. Choose a distinct catalog name or edit that entry directly.',
        );
      }
      await pluginOperation('apps.core', 'preflight_catalog', { id });
      await pluginOperation('apps.core', 'upsert_catalog', candidate);
      root.dataset.appsView = 'applications';
      toast('Added to My apps. Review its settings, then choose Install.');
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      status(
        selectedFeedback,
        errorMessage(error, 'Could not add this definition to the catalog.'),
      );
      save.disabled = false;
    }
  };
  section.append(title, help, form, selected);
  queueMicrotask(() => form.requestSubmit());
  return section;
}

export function searchTextLabel(value) {
  const query = String(value || '').trim();
  return query ? `Results for “${query}”` : 'Catalog results';
}

export function dockerHubRuntimeOptions(installedPluginIds) {
  return ['docker', 'podman']
    .filter((runtime) => installedPluginIds?.has(runtimePluginId(runtime)))
    .map((runtime) => [runtime, runtime === 'docker' ? 'Docker' : 'Podman']);
}
