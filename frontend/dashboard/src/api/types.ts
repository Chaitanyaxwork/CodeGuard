export type ConnectionStatus =
  | "disconnected"
  | "connecting"
  | "reachable-unverified"
  | "connected"
  | "backend-starting"
  | "error"
  | "rejected";

export interface LocalConnectionSettings {
  baseUrl: string;
  healthPath: string;
}

export interface BackendHealthResult {
  status: "reachable-unverified" | "connected" | "backend-starting";
  httpStatus: number;
  message: string;
}
