import type { ScannerPlugin, ToolId } from './types';
import { GitleaksPlugin } from './plugins/gitleaks';
import { TrivyPlugin } from './plugins/trivy';
import { OpengrepPlugin } from './plugins/opengrep';
import { CheckovPlugin } from './plugins/checkov';
import { ContainerPlugin } from './plugins/container';
import { NucleiPlugin } from './plugins/nuclei';

export class ScannerRegistry {
  private static plugins: Map<ToolId, ScannerPlugin> = new Map([
    ['gitleaks', new GitleaksPlugin()],
    ['trivy', new TrivyPlugin()],
    ['opengrep', new OpengrepPlugin()],
    ['checkov', new CheckovPlugin()],
    ['container', new ContainerPlugin()],
    ['nuclei', new NucleiPlugin()],
  ]);

  /**
   * Returns the registered plugin for the given toolId
   */
  public static get(toolId: ToolId): ScannerPlugin | undefined {
    return this.plugins.get(toolId);
  }

  /**
   * Returns all registered plugins
   */
  public static getAll(): ScannerPlugin[] {
    return Array.from(this.plugins.values());
  }

  /**
   * Returns implemented / active plugins (Milestone 1: Gitleaks)
   */
  public static getActive(): ScannerPlugin[] {
    return this.getAll().filter((p) => p.isImplemented);
  }

  /**
   * Checks availability of all registered scanner binaries
   */
  public static async getAvailabilityMap(): Promise<Record<ToolId, boolean>> {
    const result: Partial<Record<ToolId, boolean>> = {};
    for (const [toolId, plugin] of this.plugins.entries()) {
      result[toolId] = await plugin.isAvailable();
    }
    return result as Record<ToolId, boolean>;
  }
}
