// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { getEnclaveBasePath } from '@/lib/enclave-isolation';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

const API_BASE_URL = import.meta.env.VITE_API_URL ?? '';

interface SetupStatus {
  initialized: boolean;
  has_users: boolean;
}

/** Sends a new instance to /setup until it has its first user. */
export function SetupRedirect({ children }: { children: ReactNode }) {
  const [isChecking, setIsChecking] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);
  const location = useLocation();
  // An instance that is set up stays set up, so one yes ends the checks. Until
  // then, check on every navigation: finishing /setup changes the answer.
  const isSetUp = useRef(false);

  useEffect(() => {
    if (isSetUp.current) return;
    // Skip check if already on setup page
    if (location.pathname === '/setup') {
      setIsChecking(false);
      return;
    }

    const checkSetupStatus = async () => {
      try {
        const response = await fetch(`${API_BASE_URL || getEnclaveBasePath()}/api/setup/status`);
        if (response.ok) {
          const status: SetupStatus = await response.json();
          // Need setup if not initialized AND no users exist
          const needed = !status.initialized && !status.has_users;
          isSetUp.current = !needed;
          setNeedsSetup(needed);
        }
      } catch {
        // If we can't check, assume setup is done
        setNeedsSetup(false);
      } finally {
        setIsChecking(false);
      }
    };

    checkSetupStatus();
  }, [location.pathname]);

  if (isChecking) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <LoadingIcon variant="nano" className="w-8 h-8 text-primary" />
      </div>
    );
  }

  if (needsSetup && location.pathname !== '/setup') {
    return <Navigate to="/setup" replace />;
  }

  return <>{children}</>;
}
