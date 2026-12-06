import {
  createBaseLabApp,
  verifyRouterSecret,
  type BaseCloudRunEnv,
  type StateStore
} from '@c2pig/lab-runtime';
import {
  onRequestPost as evaluatePrPost,
  type DevSecOpsEnv
} from './routes/evaluate-pr';
import {
  onRequestGet as pipelineRunsGet,
  type DevSecOpsEnvWithGitHub
} from './routes/pipeline-runs';

export { verifyRouterSecret };

export interface CloudRunEnv extends DevSecOpsEnv, DevSecOpsEnvWithGitHub, BaseCloudRunEnv {}

export function createCloudRunApp(options?: {
  env?: CloudRunEnv;
  kv?: StateStore;
}) {
  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'devsecops-gatekeeper',
    env: options?.env,
    kv: options?.kv,
    extraEnv: {
      GITHUB_TOKEN: process.env.GITHUB_TOKEN
    },
    registerRoutes: (app, wrap) => {
      app.post('/api/devsecops-gatekeeper/evaluate-pr', wrap(evaluatePrPost));
      app.get('/api/devsecops-gatekeeper/pipeline-runs', wrap(pipelineRunsGet));
    }
  });
}
