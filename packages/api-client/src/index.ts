import type { ProjectList, Report } from "@doctor/types";

// Native clients can implement the same contract via their own IPC transport.
export interface DoctorClient {
  projects(signal?: AbortSignal): Promise<ProjectList>;
  report(id: string, signal?: AbortSignal): Promise<Report>;
}

async function read<T extends ProjectList | Report>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    signal,
    credentials: "omit",
    redirect: "error",
    mode: "same-origin",
  });
  if (!response.ok) {
    throw new Error(
      response.status === 404
        ? "No saved report for this project. Check the address or select another project."
        : "Doctor could not load the report. Refresh or reopen the local address.",
    );
  }
  const data: T = await response.json();
  if (data.schema_version !== 1) throw new Error("Unsupported Doctor report format.");
  return data;
}

export const httpClient: DoctorClient = {
  projects: (signal) => read<ProjectList>("./api/projects", signal),
  report(id, signal) {
    if (!/^[a-zA-Z0-9_-]+$/.test(id)) return Promise.reject(new Error("Invalid project identifier."));
    return read<Report>(`./api/projects/${id}`, signal);
  },
};

// Pass Tauri's invoke function at the desktop boundary. No Tauri runtime is
// bundled into the browser client.
export function desktopClient(
  invoke: <T>(name: string, args?: Record<string, unknown>) => Promise<T>,
): DoctorClient {
  return {
    projects: () => invoke<ProjectList>("doctor_projects"),
    report: (id) => invoke<Report>("doctor_report", { id }),
  };
}
