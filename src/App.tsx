import React, { useState } from 'react';
import { LabLeaseGuard } from '@c2pig/lab-shell';
import { DevSecOpsGatekeeperPage } from './pages/DevSecOpsGatekeeperPage';
import { LabBriefModal } from './components/devsecops-gatekeeper/LabBriefModal';
import { resetDevSecOpsEngineStore } from './engine/devsecopsEngine';

export default function App(): React.ReactElement {
  const [showLabBrief, setShowLabBrief] = useState(false);
  const [leaseResetKey, setLeaseResetKey] = useState(0);

  return (
    <>
      <LabLeaseGuard
        labSlug="devsecops-gatekeeper"
        labTitle="DevSecOps & Supply-Chain Gatekeeper"
        onLeaseEnded={() => {
          resetDevSecOpsEngineStore();
          setLeaseResetKey((k) => k + 1);
        }}
        onOpenLabFlow={() => setShowLabBrief(true)}
      >
        <DevSecOpsGatekeeperPage
          key={leaseResetKey}
          onBack={() => {
            window.location.href =
              window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'
                ? 'http://localhost:5173/'
                : 'https://0trust.dev/';
          }}
          onOpenLabFlow={() => setShowLabBrief(true)}
        />
      </LabLeaseGuard>

      <LabBriefModal open={showLabBrief} onClose={() => setShowLabBrief(false)} />
    </>
  );
}
