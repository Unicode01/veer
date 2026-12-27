export {};

declare global {
  interface VeerPluginUIRecord<T = unknown> {
    id?: number;
    key: string;
    data: T;
    enabled: boolean;
    revision: number;
    created_at?: string;
    updated_at?: string;
    runtime_status?: Record<string, unknown> | null;
    runtime_error?: string;
  }

  interface VeerPluginUIError extends Error {
    payload?: Record<string, unknown> | null;
    status?: number;
    runtime_status?: Record<string, unknown> | null;
    runtime_error?: string;
  }

  interface VeerPluginRecordPicker {
    element: HTMLElement;
    select: HTMLSelectElement;
    input: HTMLInputElement;
    value(): string;
    isNew(): boolean;
    keys(): string[];
    setKeys(values: string[], selected?: string, forceNew?: boolean): void;
    selectKey(key: string): void;
    resetNew(suggestedKey?: string): void;
    refreshLabels(): void;
    onChange(listener: (detail: { key: string; isNew: boolean }) => void): this;
  }

  interface VeerPluginCollectionColumn {
    key: string;
    label?: string | (() => string);
    placeholder?: string | (() => string);
    type?: string;
    min?: number | string;
    max?: number | string;
    step?: number | string;
    inputmode?: string;
    wide?: boolean;
  }

  interface VeerPluginCollectionEditor<T extends Record<string, unknown> = Record<string, unknown>> {
    element: HTMLElement;
    add(value?: Partial<T>): unknown;
    setValues(values: T[]): void;
    values(): T[];
    refreshLabels(): void;
    count(): number;
  }

  interface VeerPluginFileInfo {
    area: string;
    name: string;
    bytes: number;
    sha256: string;
    updated_at: string;
  }

  interface VeerPluginFileArea {
    area: string;
    description: string;
    max_bytes: number;
    max_files: number;
    extensions: string[];
    verified: boolean;
    ui: string[];
    bytes: number;
    files: VeerPluginFileInfo[];
  }

  interface VeerPluginHostBridge {
    readonly pluginId: string;
    readonly locale: string;
    readonly classes: Record<string, string>;
    readonly resources: Array<{
      id: string;
      description: string;
      methods: string[];
      runtime_update: string;
      max_records: number;
      max_record_bytes: number;
      schema_version: number;
      schema: Record<string, unknown> | null;
      schema_digest: string;
    }>;
    readonly actions: Array<{
      id: string;
      description: string;
      runtime_update: string;
      max_payload_bytes: number;
      request_schema_version: number;
      request_schema: Record<string, unknown> | null;
      request_schema_digest: string;
      response_schema_version: number;
      response_schema: Record<string, unknown> | null;
      response_schema_digest: string;
    }>;
    readonly rpcLimits: {
      max_inflight: number;
      max_payload_bytes: number;
      max_pending_bytes: number;
    };
    h<K extends keyof HTMLElementTagNameMap>(tag: K, options?: {
      className?: string;
      text?: unknown;
      title?: string;
      attrs?: Record<string, string | number | boolean | null | undefined>;
    } | null, children?: Node | string | number | Array<Node | string | number | null | undefined>): HTMLElementTagNameMap[K];
    stack(children?: unknown, options?: Record<string, unknown>): HTMLElement;
    card(children?: unknown, options?: Record<string, unknown>): HTMLElement;
    button(text: string, onClick?: ((event: MouseEvent) => void) | null, secondary?: boolean): HTMLButtonElement;
    setButtonState(button: HTMLButtonElement, state?: {
      busy?: boolean;
      disabled?: boolean;
      hidden?: boolean;
      label?: string;
      title?: string;
      state?: string;
      tone?: 'danger' | string;
    }): HTMLButtonElement;
    badge(text: string, title?: string): HTMLElement;
    /**
     * A status pill. Give the tone (`live` is green): without one the colour
     * is guessed from words in the text, and what it does not know is green.
     */
    status(text: string, tone?: 'live' | 'off' | 'warn' | 'error'): HTMLElement;
    stat(label: string, value: unknown, detail?: string): HTMLElement;
    table(headers: unknown[], rows: unknown[][]): HTMLTableElement;
    recordPicker(options?: Record<string, unknown>): VeerPluginRecordPicker;
    collectionEditor<T extends Record<string, unknown> = Record<string, unknown>>(options: {
      columns: VeerPluginCollectionColumn[];
      addLabel?: string | (() => string);
      emptyLabel?: string | (() => string);
      removeLabel?: string | (() => string);
      removeText?: string | (() => string);
    }): VeerPluginCollectionEditor<T>;
    t(messages: Record<string, Record<string, string>>, key: string, params?: Record<string, unknown>): string;
    onLocaleChange(callback: (locale: string) => void): () => void;
    /** @deprecated Draws inside the iframe; use notify. */
    toast(message: string, timeout?: number): HTMLElement;
    errorText(error: unknown, fallback?: string): string;
    /** @deprecated Draws inside the iframe; use notifyError. */
    toastError(error: unknown, timeout?: number): HTMLElement;
    /** Host notification. False when hidden or rate limited; never rejects. */
    notify(message: string, timeout?: number, tone?: 'info' | 'success' | 'error' | 'warning'): Promise<boolean>;
    notifyError(error: unknown, timeout?: number): Promise<boolean>;
    /** Mirror up to two local buttons (one primary) in the host header. [] removes them. */
    headerActions(buttons: HTMLButtonElement[]): void;
    confirm(options: {
      title?: string;
      message: string;
      confirmText?: string;
      cancelText?: string;
      danger?: boolean;
    }): Promise<boolean>;
    requestResize(): void;
    /**
     * A "?" button whose aria-label (`text`) the host shows in one tooltip on
     * hover, focus or tap. Missing on older hosts: check before calling.
     */
    tip(text: string): HTMLButtonElement;
    /**
     * A quiet notice: `content` (text or nodes) on the page's own ground with
     * a dot for the tone and a close button. A closed notice stays closed while
     * the page lives, as long as `key` (by default its text) is the same, so a
     * redraw does not bring it back; `remember: false` only hides this one
     * (for an action error the page clears in `onClose`, so the next failure
     * shows again). `dismissible: false` leaves out the close button (for a
     * prompt that waits for a decision). Missing on older hosts: check before
     * calling.
     */
    notice(content: string | Node | Array<string | Node>, options?: {
      tone?: 'warn' | 'danger' | 'info' | 'ok';
      key?: string;
      dismissible?: boolean;
      remember?: boolean;
      className?: string;
      onClose?: () => void;
    }): HTMLDivElement;
    /**
     * Shows `nodes` in `parent` like `parent.replaceChildren(...nodes)`, but in
     * place: what is on the page changes only where it differs, so a redraw
     * loses no click, focus or selected text. A node with a `patchKey` property
     * is found again wherever it went; null and undefined are left out. Set
     * listeners as properties: `onclick`, `onchange`, `oninput`, `onkeydown`,
     * `onfocus`, `onblur`, `onmouseenter`, `onmouseleave` and `ontoggle` go over
     * to the node that stays, others do not. Missing on older hosts: check
     * before calling, and fall back to `replaceChildren`.
     */
    patch(parent: Element, nodes: Iterable<Node | null | undefined>): void;
    /**
     * Scrolls the dashboard (the frame is as tall as its page) by the least
     * amount that shows `element` below the top bar; `block: "start"` aligns
     * its top. Missing on older hosts: check before calling.
     */
    scrollIntoView(element: Element, options?: { block?: 'start' | 'nearest' }): void;
    /**
     * Open a host page (`core:<page>`) or a plugin page (`plugin:<id>`) listed
     * in `ui.navigate` (ui.navigate.v1). Params (at most 16 string values) go
     * to the target plugin page only. Rejects when the target is not allowed,
     * unavailable or the page is hidden.
     */
    navigate(target: string, options?: { params?: Record<string, string> }): Promise<boolean>;
    /** Called when another page navigates here with params. */
    onNavigate(callback: (params: Record<string, string>) => void): () => void;
    /** The params of the navigation that opened or last reached this page. */
    readonly navigation: { readonly params: Readonly<Record<string, string>> };
    /**
     * Read-only mode (contract 22): the panel cannot change anything, so
     * writes through `data`, `plugins.resources` and actions answer 423
     * unless the action is a runtime query or declares `read_only: "plugin"`.
     * Disable editing controls while it is true.
     */
    readonly readOnly: boolean;
    /** Called when read-only mode turns on or off. */
    onReadOnlyChange(callback: (readOnly: boolean) => void): () => void;
    /**
     * File areas (control.files.v1) granted to this page by the manifest's
     * `ui`. Data streams as a Blob to the host: no JSON, no Base64. A plugin
     * that refuses a file (its verify action) rejects with its own reason.
     * Missing on older hosts: check before calling.
     */
    files?: {
      readonly areas: Array<{
        area: string;
        description: string;
        max_bytes: number;
        max_files: number;
        extensions: string[];
        verified: boolean;
        methods: Array<'list' | 'get' | 'put' | 'delete'>;
      }>;
      list(area: string): Promise<VeerPluginFileArea>;
      list(): Promise<{ plugin_id: string; bytes: number; limit_bytes: number; areas: VeerPluginFileArea[] }>;
      /** A text file of at most 8 MiB. */
      text(area: string, name: string): Promise<{ name: string; text: string; sha256: string; bytes: number }>;
      get(area: string, name: string): Promise<{ name: string; blob: Blob; sha256: string; bytes: number }>;
      /** Lets the browser save the file. */
      download(area: string, name: string): Promise<unknown>;
      /** Fails after 120 s without progress. */
      put(area: string, name: string, data: Blob | File | ArrayBuffer | ArrayBufferView | string, options?: {
        sha256?: string;
        onProgress?: (progress: { loaded: number; total: number }) => void;
      }): Promise<VeerPluginFileInfo>;
      remove(area: string, name: string): Promise<{ deleted: boolean }>;
    };
    data: {
      list<T = unknown>(resource: string, options?: { limit?: number; offset?: number }): Promise<{ records: VeerPluginUIRecord<T>[]; runtime_status?: unknown }>;
      get<T = unknown>(resource: string, key: string): Promise<VeerPluginUIRecord<T>>;
      create<T = unknown>(resource: string, data: T, options?: { key?: string; enabled?: boolean }): Promise<VeerPluginUIRecord<T>>;
      update<T = unknown>(resource: string, key: string, data: T, options?: { enabled?: boolean }): Promise<VeerPluginUIRecord<T>>;
      upsert<T = unknown>(resource: string, key: string, data: T, options?: { enabled?: boolean }): Promise<VeerPluginUIRecord<T>>;
      delete(resource: string, key: string): Promise<unknown>;
    };
    plugins: {
      resources: {
        list<T = unknown>(plugin: string, resource: string, options?: { limit?: number; offset?: number }): Promise<{ records: VeerPluginUIRecord<T>[] }>;
        get<T = unknown>(plugin: string, resource: string, key: string): Promise<VeerPluginUIRecord<T>>;
      };
    };
    assets: {
      text(path: string): Promise<string>;
      json<T = unknown>(path: string): Promise<T>;
      style(path: string, options?: { media?: string }): Promise<HTMLStyleElement>;
      script(path: string): Promise<HTMLScriptElement>;
      dataURL(path: string): Promise<string>;
    };
    /** The value the plugin returned is in `result`, only for a `runtime_query` action. */
    action<T = unknown>(name: string, payload?: unknown): Promise<{ plugin_id: string; action_id: string; status: string; result?: T }>;
  }

  interface Element {
    /** Under which `VeerPluginHost.patch` finds this node again. */
    patchKey?: string | number;
  }

  interface Window {
    VeerPluginHost: VeerPluginHostBridge;
  }
}
