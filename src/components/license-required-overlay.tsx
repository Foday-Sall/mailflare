import type { LicenseRequiredOverlayProps } from "./license-required-overlay-types";

export function LicenseRequiredOverlay({ required, children }: LicenseRequiredOverlayProps) {
	return <div className="relative">{children}<div className="absolute inset-0 z-10 flex items-center justify-center rounded-3xl bg-white/50 p-6 backdrop-blur-[1px]"><div className="max-w-sm rounded-2xl border border-neutral-200 bg-white p-6 text-center shadow-xl"><h2 className="font-semibold text-neutral-900">{required} access is unavailable</h2><p className="mt-2 text-sm text-neutral-600">This feature is not enabled for this installation.</p></div></div></div>;
}
