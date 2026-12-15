import { useLayoutEffect, useMemo, useRef } from 'react';
import { makeIdempotencyKey } from '@/api/client';
import { clientError, isApiError } from '@/api/errors';
import { isConfirmedDeviceAction } from '@/api/normalize';
import { invalidateDeviceQueries } from '@/api/queries';
import type { CreateDeviceRequest, DeviceActionBody, DeviceActionResponse, NormalizedDevice } from '@/api/types';
import { useRuntime } from '@/app/providers/runtime';
import { StepUpCancelledError } from '@/stores/stepUp';

/** A dialog owns its unresolved write intents. Keep only non-secret device
 * inputs in memory. Repeated identical calls share one in-flight request, a
 * step-up retry reuses the key, and scope/session changes reject late results. */
export function useDeviceWrites(scope: string | null) {
  const { api, authStore, queryClient, stepUp } = useRuntime();
  const pending = useRef(new Map<string, string>());
  const inFlight = useRef(new Map<string, Promise<unknown>>());
  const owner = useRef<string | null>(null);
  const generation = useRef(0);
  useLayoutEffect(() => {
    owner.current = scope;
    const intents = pending.current;
    const active = inFlight.current;
    const clear = () => {
      intents.clear();
      active.clear();
      generation.current += 1;
    };
    const identity = () => {
      const { session } = authStore.getState();
      return JSON.stringify([session?.device?.id, session?.session?.id]);
    };
    let previous = identity();
    const unsubscribe = authStore.subscribe(() => {
      const current = identity();
      if (authStore.getState().status !== 'authenticated' || previous !== current) clear();
      previous = current;
    });
    return () => {
      owner.current = null;
      clear();
      unsubscribe();
    };
  }, [scope, authStore]);

  return useMemo(() => {
    const run = <T extends DeviceActionResponse | NormalizedDevice>(
      target: string | null, body: CreateDeviceRequest | DeviceActionBody, send: (key: string) => Promise<T>,
    ): Promise<T> => {
      const intents = pending.current;
      const active = inFlight.current;
      if (!scope || owner.current !== scope || authStore.getState().status !== 'authenticated') {
        return Promise.reject(new StepUpCancelledError());
      }
      const intent = JSON.stringify([scope, target, body]);
      const existing = active.get(intent) as Promise<T> | undefined;
      if (existing) return existing;
      const key = intents.get(intent) ?? makeIdempotencyKey();
      intents.set(intent, key);
      const epoch = generation.current;
      const check = () => {
        if (generation.current !== epoch || owner.current !== scope
            || authStore.getState().status !== 'authenticated' || intents.get(intent) !== key) {
          throw new StepUpCancelledError();
        }
      };
      const entry: { task: Promise<T> | null } = { task: null };
      const task = (async () => {
        try {
          const result = await stepUp.run(() => {
            check();
            return send(key);
          });
          check();
          if ('ok' in result) {
            const actionResult = result as DeviceActionResponse;
            const actionName = 'action' in body ? body.action : null;
            if (actionResult.ok === true && actionResult.replaySecretOmitted === true) {
              // A replay has completed on the server; the next explicit action uses a fresh key.
              intents.delete(intent);
              return result;
            }
            if (actionResult.nativeDelivery !== undefined) {
              // A native picker/save outcome is authoritative, including an explicit saved result.
              if (!['unknown', 'cancelled', 'unsafe_destination'].includes(actionResult.nativeDelivery)) {
                intents.delete(intent);
              }
              return result;
            }
            if (!isConfirmedDeviceAction(actionResult, actionName)) {
              throw clientError('invalid_response');
            }
            intents.delete(intent);
            return result;
          }
          if (result.id.length === 0) throw clientError('invalid_response');
          intents.delete(intent);
          return result;
        } catch (error) {
          check();
          if (isApiError(error) && error.status >= 400 && error.status < 500
              && ![408, 429].includes(error.status) && !error.isFreshLoginRequired && error.code !== 'idempotency_in_progress') {
            intents.delete(intent);
            if (error.code === 'idempotency_conflict' || error.status === 404) invalidateDeviceQueries(queryClient);
          }
          throw error;
        } finally {
          if (active.get(intent) === entry.task) active.delete(intent);
        }
      })();
      entry.task = task;
      active.set(intent, task);
      return task;
    };
    return {
      create: (body: CreateDeviceRequest) => run(null, body, key => api.devices.create(body, key)),
      action: (target: string, body: DeviceActionBody) => run(target, body, key => api.devices.action(target, body, key)),
    };
  }, [api, authStore, queryClient, scope, stepUp]);
}
