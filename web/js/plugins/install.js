// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { refresh } from '../home/dashboard.js';
import { compareReleaseVersions, errorMessage, toast } from '../shell/router.js';

export function bytesToBase64(bytes) {
  let output = '';
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    output += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(output);
}

export function pendingPluginInstallJobs() {
  try {
    const stored = JSON.parse(sessionStorage.getItem('homekhelper.pendingPluginInstall') || 'null');
    const jobs = Array.isArray(stored) ? stored : stored ? [stored] : [];
    return jobs.filter((job) => job && typeof job.id === 'string');
  } catch {
    return [];
  }
}

export function rememberPendingPluginInstall(job) {
  try {
    const jobs = pendingPluginInstallJobs().filter((entry) => entry.id !== job.id);
    jobs.push(job);
    sessionStorage.setItem('homekhelper.pendingPluginInstall', JSON.stringify(jobs.slice(-32)));
    return true;
  } catch {
    // Browser storage can be disabled by privacy settings or quota. It must not block a
    // server-side generation request; the daemon remains the source of job status.
    return false;
  }
}

export function forgetPendingPluginInstall(jobId) {
  try {
    const jobs = pendingPluginInstallJobs().filter((job) => job.id !== jobId);
    if (jobs.length) {
      sessionStorage.setItem('homekhelper.pendingPluginInstall', JSON.stringify(jobs));
    } else {
      sessionStorage.removeItem('homekhelper.pendingPluginInstall');
    }
  } catch {
    // Job completion is already persisted by the daemon; browser cleanup is best effort.
  }
}

export function isTerminalGenerationJob(job) {
  return Boolean(job && ['completed', 'failed'].includes(job.state));
}

export function isActiveGenerationJob(job) {
  return Boolean(job && ['building', 'installing'].includes(job.state));
}

export async function retryPluginGenerationJob(root, job, retryButton) {
  if (!job?.plugin_id || !['install', 'remove'].includes(job.plugin_operation)) return;

  retryButton.disabled = true;
  const requiresFreshJob = /stale base generation|different active generation/i.test(
    job.message || '',
  );
  const jobId = requiresFreshJob ? crypto.randomUUID() : job.id;
  const request =
    job.plugin_operation === 'remove'
      ? {
          job_id: jobId,
          plugin_id: job.plugin_id,
          confirmation: `REMOVE PLUGIN ${job.plugin_id}`,
        }
      : {
          job_id: jobId,
          plugin_id: job.plugin_id,
          version_requirement: job.version_requirement || '*',
        };
  const endpoint =
    job.plugin_operation === 'remove'
      ? '/api/v1/generations/plugins/remove'
      : '/api/v1/generations/plugins/install';

  rememberPendingPluginInstall({
    id: jobId,
    plugin_id: job.plugin_id,
    operation: job.plugin_operation,
    version_requirement: job.version_requirement || '*',
  });
  try {
    const retriedJob = await json(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(request),
    });
    toast(
      `${job.plugin_operation === 'remove' ? 'Plugin removal' : 'Plugin installation'} ${retriedJob.state || 'resumed'}.`,
    );
    const refreshed = await refreshGenerationJobsAfterSubmission(
      root,
      'The plugin request was accepted, but its status could not be refreshed.',
    );
    if (!refreshed) retryButton.disabled = false;
  } catch (error) {
    await handlePluginSubmissionFailure(root, jobId, error, 'Plugin operation retry failed.');
    retryButton.disabled = false;
  }
}

export function watchGenerationJobStatus(root, notice, jobId) {
  let delayMs = 2000;

  const poll = async () => {
    if (!notice.isConnected) return;

    try {
      const jobs = await json('/api/v1/generations/jobs');
      if (!notice.isConnected) return;

      const job = jobs.find((candidate) => candidate.id === jobId);
      if (isTerminalGenerationJob(job)) {
        renderGenerationJobs(root, jobs);
        return;
      }

      notice.textContent = job
        ? `System generation deployment is ${job.state}${job.message ? `: ${job.message}` : '.'}`
        : 'System generation deployment status is not available yet; checking again.';
      delayMs = job ? 2000 : Math.min(delayMs * 2, 30_000);
    } catch (error) {
      if (!notice.isConnected) return;
      notice.textContent =
        `Deployment status check failed; retrying. ${errorMessage(error, '')}`.trim();
      delayMs = Math.min(delayMs * 2, 30_000);
    }

    if (notice.isConnected) window.setTimeout(poll, delayMs);
  };

  window.setTimeout(poll, delayMs);
}

export function watchPluginInstallStatus(root, notice, jobId) {
  let delayMs = 2000;

  const poll = async () => {
    if (!notice.isConnected) return;

    try {
      const jobs = await json('/api/v1/generations/jobs');
      if (!notice.isConnected) return;

      const job = jobs.find((candidate) => candidate.id === jobId);
      if (isTerminalGenerationJob(job)) {
        forgetPendingPluginInstall(jobId);
        renderGenerationJobs(root, jobs);
        return;
      }

      const verb = job?.plugin_operation === 'remove' ? 'removal' : 'install';
      notice.textContent = job
        ? `Plugin ${verb} ${job.plugin_id || 'request'} is ${job.state}; checking automatically.`
        : 'Plugin generation is waiting for the builder; checking automatically.';
      delayMs = 2000;
    } catch (error) {
      if (!notice.isConnected) return;
      notice.textContent =
        `Install status check failed; retrying automatically. ${errorMessage(error, '')}`.trim();
      delayMs = Math.min(delayMs * 2, 30_000);
    }

    if (notice.isConnected) window.setTimeout(poll, delayMs);
  };

  window.setTimeout(poll, delayMs);
}

export async function refreshGenerationJobsAfterSubmission(root, acceptedMessage) {
  try {
    renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
    return true;
  } catch (error) {
    toast(`${acceptedMessage} ${errorMessage(error, 'The status list is unavailable.')}`.trim());
    return false;
  }
}

export async function handlePluginSubmissionFailure(root, jobId, error, fallbackMessage) {
  try {
    const jobs = await json('/api/v1/generations/jobs');
    const serverJobExists = jobs.some((job) => job.id === jobId);
    const definitiveRejectionStatuses = new Set([400, 401, 403, 404, 409, 422]);
    if (!serverJobExists && definitiveRejectionStatuses.has(error?.status)) {
      // A proxy can return 5xx while the daemon continues processing the request. Only clear
      // an optimistic entry after a definitive client-error response and a successful status
      // lookup confirms that the daemon did not persist the job.
      forgetPendingPluginInstall(jobId);
    }
    renderGenerationJobs(root, jobs);
  } catch {
    // If status reconciliation also fails, preserve the ID. The original request may have
    // succeeded and only its response may have been lost.
  }
  toast(errorMessage(error, fallbackMessage));
}

export function renderCoreReleaseRefresh(root) {
  if (state.currentSubject?.roles?.includes('administrator') !== true) return;

  const section = document.createElement('section');
  section.className = 'ui-card settings-section';
  const heading = document.createElement('h3');
  heading.textContent = 'Prepare a HomeKhelper update';
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Downloads the selected public GitHub release using the root-pinned SHA-256 snapshot, verifies it, and stages a hash-only generation. Starting deployment is a separate action.';

  const form = document.createElement('form');
  form.className = 'settings-create-form';
  const label = document.createElement('label');
  label.className = 'ui-field';
  label.textContent = 'Available HomeKhelper releases';
  const releaseSelect = document.createElement('select');
  releaseSelect.className = 'ui-field-control';
  releaseSelect.name = 'tag';
  releaseSelect.required = true;
  releaseSelect.setAttribute('aria-label', 'Select a HomeKhelper release to install');
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = 'Loading GitHub releases…';
  releaseSelect.append(placeholder);
  label.append(releaseSelect);
  const releaseMeta = document.createElement('p');
  releaseMeta.className = 'hint';
  releaseMeta.textContent =
    'Release information is refreshed automatically when this section opens.';
  releaseSelect.onchange = () => {
    const release = releases.find((item) => item.tag === releaseSelect.value);
    releaseMeta.textContent = release
      ? `${release.prerelease ? 'Pre-release' : 'Stable release'} · ${release.target} · SHA-256 ${release.digest}`
      : 'Choose a compatible release.';
  };
  let releases = [];
  const refreshReleases = ui.button('Refresh release list', {
    variant: 'secondary',
    onClick: () => loadReleases(),
  });

  const activateLabel = document.createElement('label');
  activateLabel.className = 'checkbox-label';
  const activate = document.createElement('input');
  activate.type = 'checkbox';
  activate.checked = true;
  activateLabel.append(activate, document.createTextNode(' Activate after installation'));

  const status = document.createElement('p');
  status.className = 'ui-alert';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'No update has been prepared from this page yet.';
  const button = document.createElement('button');
  button.className = 'ui-button';
  button.textContent = 'Download and stage';
  button.type = 'submit';
  form.append(label, releaseMeta, refreshReleases, activateLabel, button);

  form.onsubmit = async (event) => {
    event.preventDefault();
    if (button.disabled) return;
    const tag = releaseSelect.value.trim();
    if (!/^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(tag)) {
      status.className = 'ui-alert ui-alert--danger';
      status.setAttribute('role', 'alert');
      status.textContent = 'Enter a semantic-version tag such as v1.2.3.';
      releaseSelect.focus();
      return;
    }

    button.disabled = true;
    form.setAttribute('aria-busy', 'true');
    status.className = 'ui-alert';
    status.setAttribute('role', 'status');
    status.textContent = `Checking GitHub’s published digest for ${tag}…`;
    let job;
    try {
      const verified = await json('/api/v1/generations/core-release/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tag }),
      });
      status.textContent = `GitHub digest verified for ${verified.tag}; creating a deployment job…`;
      job = await json('/api/v1/generations/jobs', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ activate: activate.checked }),
      });
      status.textContent = `GitHub digest verified. Downloading, checking, and staging ${tag}…`;
      const prepared = await json('/api/v1/generations/core-release/prepare', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ job_id: job.id, tag }),
      });
      status.textContent = `${tag} is staged as generation ${prepared.job.generation_id}. It has not been installed or activated.`;
      const install = document.createElement('button');
      install.type = 'button';
      install.className = 'ui-button';
      install.textContent = 'Install generation';
      install.onclick = async () => {
        if (
          !window.confirm(
            `Install ${tag}${activate.checked ? ' and activate' : ''}? HomeKhelper will verify the staged generation and roll back if its health check fails.`,
          )
        )
          return;
        install.disabled = true;
        status.textContent = 'Starting offline verification and installation…';
        try {
          const started = await json(
            `/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`,
            { method: 'POST' },
          );
          status.textContent =
            started.state === 'completed'
              ? `Generation ${prepared.job.generation_id} installed${job.activate ? ' and activated' : ''}.`
              : `Generation deployment is ${started.state || 'running'}; HomeKhelper will verify it${job.activate ? ' and activate it with the health gate' : ''}.`;
          button.hidden = true;
        } catch (error) {
          status.className = 'ui-alert ui-alert--danger';
          status.setAttribute('role', 'alert');
          status.textContent = errorMessage(error, `Could not start deployment job ${job.id}.`);
          install.disabled = false;
        }
      };
      section.append(install);
    } catch (error) {
      status.className = 'ui-alert ui-alert--danger';
      status.setAttribute('role', 'alert');
      status.textContent = errorMessage(
        error,
        job
          ? `Release preparation failed for job ${job.id}; the same job can be retried from its status.`
          : 'The deployment job could not be created.',
      );
    } finally {
      button.disabled = false;
      form.removeAttribute('aria-busy');
    }
  };

  section.append(heading, description, form, status);
  void loadReleases();
  root.append(section);

  async function loadReleases() {
    refreshReleases.disabled = true;
    releaseSelect.disabled = true;
    releaseSelect.replaceChildren(
      Object.assign(document.createElement('option'), {
        value: '',
        textContent: 'Checking GitHub releases…',
      }),
    );
    try {
      const snapshot = await json('/api/v1/generations/core-release/available');
      releases = Array.isArray(snapshot.releases) ? snapshot.releases : [];
      releaseSelect.replaceChildren();
      const current = document.createElement('option');
      current.value = '';
      current.textContent = releases.length
        ? `Select a version · current ${snapshot.current_version} · ${snapshot.target}`
        : 'No compatible release is available';
      releaseSelect.append(current);
      for (const release of releases) {
        const option = document.createElement('option');
        option.value = release.tag;
        const comparison = compareReleaseVersions(release.version, snapshot.current_version);
        const direction =
          comparison < 0 ? ' · downgrade' : comparison > 0 ? ' · update' : ' · installed';
        const kind = release.prerelease ? ' · pre-release' : '';
        option.textContent = `${release.tag}${kind}${direction}${release.published_at ? ` · ${new Date(release.published_at).toLocaleDateString()}` : ''}`;
        releaseSelect.append(option);
      }
      const checked = new Date(snapshot.checked_at_unix * 1000).toLocaleTimeString();
      releaseMeta.textContent = `Release list refreshed at ${checked}. Selecting a version only prepares it; installation remains a separate confirmed step.`;
    } catch (error) {
      releases = [];
      releaseSelect.replaceChildren(
        Object.assign(document.createElement('option'), {
          value: '',
          textContent: 'Release information unavailable',
        }),
      );
      releaseMeta.textContent = errorMessage(error, 'Could not refresh releases from GitHub.');
    } finally {
      releaseSelect.disabled = false;
      refreshReleases.disabled = false;
    }
  }
}

export function renderGenerationJobs(root, jobs, { includeCoreRelease = true } = {}) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Generation updates';
  const intro = document.createElement('p');
  intro.className = 'access-intro';
  intro.textContent =
    'Import a generation folder. HomeKhelper copies it into protected staging and verifies every payload hash before activation.';
  heading.append(title);
  root.append(heading, intro);
  if (includeCoreRelease) renderCoreReleaseRefresh(root);
  renderPluginBuilderInstall(root);

  const pendingPluginJobs = pendingPluginInstallJobs();
  for (const pendingPluginJob of pendingPluginJobs) {
    const recovered = jobs.find((job) => job.id === pendingPluginJob.id);
    const notice = document.createElement('p');
    notice.className = 'hint';
    const operation = pendingPluginJob.operation === 'remove' ? 'removal' : 'install';
    notice.textContent = recovered
      ? `Recovered plugin ${operation} ${recovered.plugin_id || pendingPluginJob.plugin_id}: ${recovered.state}.`
      : `Plugin ${operation} ${pendingPluginJob.plugin_id} is waiting for a status update.`;
    root.append(notice);
    if (isTerminalGenerationJob(recovered)) {
      forgetPendingPluginInstall(pendingPluginJob.id);
    } else {
      watchPluginInstallStatus(root, notice, pendingPluginJob.id);
      const refresh = settingsLaunchButton('Check install status', async () => {
        try {
          renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
        } catch (error) {
          toast(errorMessage(error, 'Generation status is unavailable.'));
        }
      });
      root.append(refresh);
    }
  }

  const activateLabel = document.createElement('label');
  activateLabel.className = 'checkbox-label';
  const activate = document.createElement('input');
  activate.type = 'checkbox';
  activate.checked = true;
  activateLabel.append(activate, document.createTextNode(' Activate after verification'));
  const input = document.createElement('input');
  input.type = 'file';
  input.className = 'ui-file-input';
  input.multiple = true;
  input.setAttribute('webkitdirectory', '');
  input.setAttribute('directory', '');
  input.setAttribute('aria-label', 'Generation folder');
  const upload = settingsLaunchButton('Import generation', async () => {
    const selected = [...(input.files || [])];
    if (!selected.length) {
      toast('Choose a generation folder first.');
      return;
    }
    const total = selected.reduce((sum, file) => sum + file.size, 0);
    if (selected.length > 4096 || total > 64 * 1024 * 1024) {
      toast(
        'The selected generation exceeds the browser import limit. Use the CLI/off-device transfer for larger artifacts.',
      );
      return;
    }
    upload.disabled = true;
    try {
      const job = await json('/api/v1/generations/jobs', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ activate: activate.checked }),
      });
      const files = await Promise.all(
        selected.map(async (file) => {
          const path =
            (file.webkitRelativePath || file.name).split('/').slice(1).join('/') || file.name;
          return { path, data_base64: bytesToBase64(new Uint8Array(await file.arrayBuffer())) };
        }),
      );
      await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/artifact`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ files }),
      });
      const started = await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`, {
        method: 'POST',
      });
      toast(
        started.state === 'completed'
          ? 'Generation deployment completed.'
          : `Generation deployment ${started.state || 'started'}; checking its health status.`,
      );
      await refreshGenerationJobsAfterSubmission(
        root,
        'The deployment was accepted, but its status could not be refreshed.',
      );
    } catch (error) {
      toast(errorMessage(error, 'Generation deployment failed.'));
      try {
        renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
      } catch {
        // Preserve the deployment error if the status refresh is unavailable.
      }
    } finally {
      upload.disabled = false;
    }
  });
  upload.disabled = true;
  input.onchange = () => {
    upload.disabled = !(input.files && input.files.length > 0);
  };
  root.append(activateLabel, input, upload);
  const locallyTrackedPluginJobs = new Set(pendingPluginJobs.map((job) => job.id));
  if (!jobs.length) {
    root.append(
      ui.emptyState(
        'No generation deployments have been submitted.',
        'A verified generation artifact will appear here after it is staged.',
      ),
    );
    return;
  }
  for (const job of jobs) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const id = document.createElement('strong');
    id.textContent = job.generation_id || job.id;
    const status = document.createElement('span');
    const subject = job.core_release_tag
      ? `Core update ${job.core_release_tag}`
      : job.plugin_operation
        ? `Plugin ${job.plugin_operation}`
        : 'Generation';
    status.textContent = `${subject} · ${job.state}${job.activate ? ' · activation requested' : ' · install only'}${job.message ? ` · ${job.message}` : ''}`;
    details.append(id, status);
    if (job.plugin_operation == null && isActiveGenerationJob(job)) {
      const progress = document.createElement('span');
      progress.className = 'muted-copy';
      progress.setAttribute('role', 'status');
      progress.textContent = 'Waiting for deployment and health verification…';
      details.append(progress);
      watchGenerationJobStatus(root, progress, job.id);
    } else if (job.plugin_operation && isActiveGenerationJob(job)) {
      if (!locallyTrackedPluginJobs.has(job.id)) {
        const progress = document.createElement('span');
        progress.className = 'muted-copy';
        progress.setAttribute('role', 'status');
        progress.textContent = `Plugin ${job.plugin_operation === 'remove' ? 'removal' : 'install'} is ${job.state}; checking automatically.`;
        details.append(progress);
        watchPluginInstallStatus(root, progress, job.id);
      }
    }
    row.append(details);
    if (job.state === 'staged' && job.plugin_operation == null) {
      const start = settingsLaunchButton('Install generation', async () => {
        start.disabled = true;
        try {
          await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`, {
            method: 'POST',
          });
          renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
        } catch (error) {
          start.disabled = false;
          toast(errorMessage(error, 'Generation deployment could not be started.'));
        }
      });
      start.setAttribute('aria-label', `Install staged generation ${job.generation_id || job.id}`);
      row.append(start);
    } else if (job.state === 'installing') {
      const resume = settingsLaunchButton('Resume deployment', async () => {
        resume.disabled = true;
        try {
          await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`, {
            method: 'POST',
          });
          renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
        } catch (error) {
          resume.disabled = false;
          toast(errorMessage(error, 'Deployment could not be resumed.'));
        }
      });
      resume.setAttribute('aria-label', `Resume deployment ${job.id}`);
      row.append(resume);
    }
    if (job.plugin_operation && job.state === 'failed') {
      const retry = settingsLaunchButton(
        /stale base generation|different active generation/i.test(job.message || '')
          ? 'Rebuild from current generation'
          : 'Retry plugin operation',
        () => retryPluginGenerationJob(root, job, retry),
      );
      retry.setAttribute('aria-label', `Retry ${job.plugin_operation} for ${job.plugin_id}`);
      retry.title = /stale base generation|different active generation/i.test(job.message || '')
        ? 'Create a new job based on the current active generation.'
        : 'Retry this persisted plugin job using the same request ID.';
      row.append(retry);
    }
    root.append(row);
  }
}

export function settingsLaunchButton(label, callback) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'ui-button';
  button.textContent = label;
  button.onclick = callback;
  return button;
}

export function renderPluginBuilderInstall(root) {
  const section = ui.card([], { className: 'settings-section' });
  const heading = document.createElement('h3');
  heading.textContent = 'Install a plugin';
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Plugin packages are checked against their pinned public GitHub source and Release asset digest before installation.';
  const state = document.createElement('p');
  state.className = 'muted-copy';
  state.textContent = 'Checking plugin installation…';
  section.append(heading, description, state);
  root.append(section);

  json('/api/v1/generations/plugin-builder')
    .then(async (builder) => {
      if (!builder.configured) {
        state.textContent =
          'Remote installation is unavailable until a GitHub-verified local plugin build service is configured.';
        return;
      }
      const installedPlugins = await json('/api/v1/plugins/external');
      if (!Array.isArray(installedPlugins)) {
        throw new Error('The installed plugin inventory is malformed.');
      }
      const catalog = await json('/api/v1/generations/plugins/catalog');
      if (
        !catalog ||
        typeof catalog.sha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(catalog.sha256) ||
        !Array.isArray(catalog.packages)
      ) {
        throw new Error('The verified plugin catalog response is malformed.');
      }
      state.remove();
      const form = document.createElement('form');
      form.className = 'settings-form';
      const installedPluginIds = new Set(
        installedPlugins.map((plugin) => plugin.id).filter((id) => typeof id === 'string'),
      );
      const verifiedPackages = catalog.packages
        .filter(
          (entry) =>
            entry &&
            typeof entry.id === 'string' &&
            typeof entry.version === 'string' &&
            typeof entry.source_repository === 'string' &&
            typeof entry.source_commit === 'string' &&
            typeof entry.source_release_tag === 'string' &&
            typeof entry.source_release_asset === 'string' &&
            typeof entry.payload_sha256 === 'string' &&
            /^[a-f0-9]{64}$/.test(entry.payload_sha256) &&
            Number.isSafeInteger(entry.payload_size_bytes),
        )
        .sort((left, right) =>
          left.id === right.id
            ? left.version.localeCompare(right.version, undefined, { numeric: true })
            : left.id.localeCompare(right.id),
        );
      if (!verifiedPackages.length) {
        state.remove();
        const empty = document.createElement('p');
        empty.className = 'muted-copy';
        empty.textContent = 'The verified plugin catalog contains no installable packages.';
        section.append(empty);
        return;
      }
      const catalogInfo = document.createElement('p');
      catalogInfo.className = 'muted-copy';
      catalogInfo.textContent = `Verified catalog SHA-256 ${catalog.sha256.slice(0, 12)}… · expires ${new Date(catalog.expires_at_unix * 1000).toLocaleString()}`;
      const packageLabel = document.createElement('label');
      packageLabel.textContent = 'Package from verified catalog';
      const packageSelect = document.createElement('select');
      packageSelect.className = 'ui-field-control';
      packageSelect.required = true;
      const choosePackage = document.createElement('option');
      choosePackage.value = '';
      choosePackage.textContent = 'Choose a plugin and version';
      packageSelect.append(choosePackage);
      verifiedPackages.forEach((plugin, index) => {
        const option = document.createElement('option');
        option.value = String(index);
        option.textContent = `${plugin.id} · v${plugin.version}${installedPluginIds.has(plugin.id) ? ' · update' : ''}`;
        packageSelect.append(option);
      });
      packageLabel.append(packageSelect);
      const pluginLabel = document.createElement('label');
      pluginLabel.textContent = 'Plugin ID';
      const pluginId = document.createElement('input');
      pluginId.required = true;
      pluginId.readOnly = true;
      pluginLabel.append(pluginId);
      const versionLabel = document.createElement('label');
      versionLabel.textContent = 'Verified version';
      const version = document.createElement('input');
      version.required = true;
      version.readOnly = true;
      versionLabel.append(version);
      const provenance = document.createElement('p');
      provenance.className = 'hint';
      provenance.setAttribute('role', 'status');
      provenance.textContent =
        'Select a package to inspect its pinned GitHub source and Release asset.';
      const install = document.createElement('button');
      install.type = 'submit';
      install.className = 'ui-button ui-button--primary';
      install.textContent = 'Build and install';
      install.disabled = true;
      const selectedPackage = () =>
        packageSelect.value === '' ? null : verifiedPackages[Number(packageSelect.value)] || null;
      const syncActionLabel = () => {
        const isUpdate = installedPluginIds.has(pluginId.value.trim());
        install.textContent = isUpdate ? 'Build plugin update' : 'Build and install';
      };
      packageSelect.addEventListener('change', () => {
        const selected = selectedPackage();
        if (!selected) {
          pluginId.value = '';
          version.value = '';
          install.disabled = true;
          provenance.textContent =
            'Select a package to inspect its pinned GitHub source and Release asset.';
          syncActionLabel();
          return;
        }
        pluginId.value = selected.id;
        version.value = `=${selected.version}`;
        install.disabled = false;
        provenance.textContent = `${selected.source_repository}@${selected.source_commit} · GitHub Release ${selected.source_release_tag}/${selected.source_release_asset} · SHA-256 ${selected.payload_sha256}`;
        syncActionLabel();
      });
      form.append(catalogInfo, packageLabel, pluginLabel, versionLabel, provenance, install);
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const selected = selectedPackage();
        if (!selected || !form.reportValidity()) return;
        install.disabled = true;
        const jobId = crypto.randomUUID();
        const installRequest = {
          id: jobId,
          plugin_id: selected.id,
          version_requirement: `=${selected.version}`,
        };
        rememberPendingPluginInstall(installRequest);
        try {
          const job = await json('/api/v1/generations/plugins/install', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              job_id: jobId,
              plugin_id: selected.id,
              version_requirement: `=${selected.version}`,
            }),
          });
          toast(
            `Plugin ${installedPluginIds.has(installRequest.plugin_id) ? 'update' : 'installation'} ${job.state}: ${job.generation_id || ''}`.trim(),
          );
          await refreshGenerationJobsAfterSubmission(
            root,
            'The plugin request was accepted, but its status could not be refreshed.',
          );
        } catch (error) {
          await handlePluginSubmissionFailure(root, jobId, error, 'Plugin installation failed.');
        } finally {
          install.disabled = false;
        }
      });
      section.append(form);

      if (installedPlugins.length) {
        const removal = document.createElement('form');
        removal.className = 'settings-form';
        const removeHeading = document.createElement('h4');
        removeHeading.textContent = 'Remove an installed plugin';
        const removeDescription = document.createElement('p');
        removeDescription.className = 'muted-copy';
        removeDescription.textContent =
          'Removal builds a new generation. The active and previous generations remain available for rollback.';
        const removeLabel = document.createElement('label');
        removeLabel.textContent = 'Plugin';
        const removePlugin = document.createElement('select');
        removePlugin.className = 'ui-field-control';
        removePlugin.required = true;
        const choosePlugin = document.createElement('option');
        choosePlugin.value = '';
        choosePlugin.textContent = 'Choose an installed plugin';
        removePlugin.append(choosePlugin);
        const removeBlocks = new Map();
        for (const plugin of installedPlugins) {
          if (typeof plugin.id !== 'string') continue;
          const dependents = installedPlugins
            .filter(
              (candidate) =>
                Array.isArray(candidate.dependencies) && candidate.dependencies.includes(plugin.id),
            )
            .map((candidate) => candidate.id);
          const option = document.createElement('option');
          option.value = plugin.id;
          option.textContent = `${plugin.name} (${plugin.id} · v${plugin.version})${dependents.length ? ` — required by ${dependents.join(', ')}` : ''}`;
          option.disabled = dependents.length > 0;
          removePlugin.append(option);
          if (dependents.length) removeBlocks.set(plugin.id, dependents);
        }
        removeLabel.append(removePlugin);
        const removeWarning = document.createElement('p');
        removeWarning.className = 'hint';
        removeWarning.setAttribute('role', 'status');
        const removeButton = document.createElement('button');
        removeButton.type = 'submit';
        removeButton.className = 'ui-button ui-button--danger';
        removeButton.textContent = 'Build removal generation';
        removeButton.disabled = true;
        removePlugin.addEventListener('change', () => {
          const dependents = removeBlocks.get(removePlugin.value);
          removeWarning.textContent = dependents
            ? `Remove dependent plugins first: ${dependents.join(', ')}.`
            : 'The previous generation remains available for rollback.';
          removeButton.disabled = !removePlugin.value || Boolean(dependents);
        });
        removal.append(removeHeading, removeDescription, removeLabel, removeWarning, removeButton);
        removal.addEventListener('submit', async (event) => {
          event.preventDefault();
          const pluginIdToRemove = removePlugin.value;
          if (!pluginIdToRemove || !removal.reportValidity()) return;
          if (
            !window.confirm(
              `Remove ${pluginIdToRemove} from the next generation? The current generation remains available for rollback.`,
            )
          )
            return;
          removeButton.disabled = true;
          const jobId = crypto.randomUUID();
          rememberPendingPluginInstall({
            id: jobId,
            plugin_id: pluginIdToRemove,
            operation: 'remove',
          });
          try {
            const job = await json('/api/v1/generations/plugins/remove', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                job_id: jobId,
                plugin_id: pluginIdToRemove,
                confirmation: `REMOVE PLUGIN ${pluginIdToRemove}`,
              }),
            });
            toast(`Plugin removal ${job.state}: ${job.generation_id || ''}`.trim());
            await refreshGenerationJobsAfterSubmission(
              root,
              'The plugin removal was accepted, but its status could not be refreshed.',
            );
          } catch (error) {
            await handlePluginSubmissionFailure(root, jobId, error, 'Plugin removal failed.');
          } finally {
            removeButton.disabled = !removePlugin.value;
          }
        });
        section.append(removal);
      }
    })
    .catch((error) => {
      state.textContent = errorMessage(
        error,
        'The verified plugin catalog could not be loaded. Check its configured GitHub commit pin, expiry, and server connectivity.',
      );
    });
}
