// Type-only declarations produce no values; type-only imports are kept for annotations.
import type { Session } from "./session";
import { type Token, verify } from "./auth";
interface Props { name: string }
type Alias = { id: number };
declare const injected: string;
declare function external(x: number): void;
function overload(x: string): string;
function overload(x: number): number;
function overload(x: any) { return x; }
export type { Props };
export interface Exported { id: number }
export declare const declared: number;
export { type Alias as Renamed, overload };
