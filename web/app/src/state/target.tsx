/* ===========================================================================
 * WHICH NODE THE PANEL MANAGES (16 §2.3)
 *
 * Full control includes managing another node's backend and configuration
 * (10 §4.3). The panel has one global answer to "which machine am I
 * changing": this node, or one node it has full control over. The answer
 * lives here; the API module adds the target header from it (api/control.ts)
 * and no screen knows about it.
 *
 * Switching remounts everything below (App keys the control state on the
 * target), so no screen can show one node's data under another's name, and
 * the revision a write is checked against is always the managed node's.
 *
 * The choice survives a reload of the tab, not a sign-out: an operator who
 * reloads should still see the node they were changing named in the bar,
 * and the next operator starts on this node.
 * ======================================================================== */
import { createContext, useCallback, useContext, useState, type ReactNode } from 'react';
import { setTargetNode } from '../api/control';
import { NODE_ID_PATTERN } from '../screens/network/address';

export interface ManagedNode {
  node_id: string;
  /** Display name as the realm directory gave it, for the bar. */
  name: string;
  /** The realm the node was chosen from, for the bar. */
  realm_name: string;
}

interface TargetApi {
  /** The managed node, or null for this node. */
  target: ManagedNode | null;
  /** Manages `node` from the next request on; null returns to this node. */
  manage: (node: ManagedNode | null) => void;
}

const STORAGE_KEY = 'xtier.target';

function restore(): ManagedNode | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const value = JSON.parse(raw) as Partial<ManagedNode> | null;
    if (!value || typeof value.node_id !== 'string' || !NODE_ID_PATTERN.test(value.node_id)) return null;
    return { node_id: value.node_id, name: typeof value.name === 'string' ? value.name : '', realm_name: typeof value.realm_name === 'string' ? value.realm_name : '' };
  } catch {
    return null;
  }
}

function persist(node: ManagedNode | null) {
  try {
    if (node) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(node));
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch { /* storage unavailable: the choice lasts until the tab reloads */ }
}

/** Forgets the managed node, for sign-out. */
export function forgetManagedNode() {
  persist(null);
  setTargetNode(null);
}

const Ctx = createContext<TargetApi>({ target: null, manage: () => {} });

export function TargetProvider({ children }: { children: ReactNode }) {
  // The API module is told before the first render below mounts, so the
  // very first request after a reload already goes to the managed node.
  const [target, setTarget] = useState<ManagedNode | null>(() => {
    const restored = restore();
    setTargetNode(restored?.node_id ?? null);
    return restored;
  });
  const manage = useCallback((node: ManagedNode | null) => {
    setTargetNode(node?.node_id ?? null);
    persist(node);
    setTarget(node);
  }, []);
  return <Ctx.Provider value={{ target, manage }}>{children}</Ctx.Provider>;
}

export function useTarget(): TargetApi {
  return useContext(Ctx);
}
