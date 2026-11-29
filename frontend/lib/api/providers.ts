import { apiRequest } from "./client";

export type ProviderSource = {
  id: string;
  name: string;
  url: string;
  checked_on: string;
};

export type ProviderDomain = {
  domain: string;
  status: string;
  source_ids: string[];
};

export type ProviderHandle = {
  suffix: string;
  status: string;
  source_ids: string[];
};

export type PaymentProvider = {
  id: string;
  name: string;
  category: string;
  status: string;
  operator?: string;
  reviewed_on: string;
  official_domains: ProviderDomain[];
  upi_handles: ProviderHandle[];
  sources: ProviderSource[];
};

export type PaymentProviderDirectory = {
  schema_version: number;
  updated_on: string;
  coverage: string;
  caveat: string;
  providers: PaymentProvider[];
};

export const providersApi = {
  directory: () =>
    apiRequest<PaymentProviderDirectory>("/reference/payment-providers", {
      credentials: "include",
    }),
};
