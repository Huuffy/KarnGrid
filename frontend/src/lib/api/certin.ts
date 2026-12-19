/** CERT-In reporting (incidents service): the rules we report under, the form, its versions and the final PDF. */
import { http } from './client';

export interface Obligation { id: string; rule: string; source: string; how: string; where: string }
export interface Standards {
  title: string;
  note: string;
  obligations: Obligation[];
  categories: { no: number; title: string }[];
  form_sections: { title: string; keys: string[] }[];
}
export type FillStatus = 'karna' | 'needs_input' | 'entered' | 'demo';
export interface FormField { key: string; label: string; value: string; source: string; status: FillStatus; derived?: string }
export interface FormPreview { form: string; basis: string; incident_id: string; version: number; fields: FormField[]; notes: string[];
  counts: Record<FillStatus, number>; demo_fill_available: boolean }
export interface ReportVersion {
  version: number;
  id: string;
  generated_at: number;
  generated_by: string;
  pdf_sha256: string;
  sent_via: string;
  email_draft: { to: string[]; cc: string[]; subject: string; body: string; status: string; note: string };
}

export const certinApi = {
  standards: async () => (await http.get<Standards>('/incidents/certin/standards')).data,
  preview: async (iid: string) => (await http.get<FormPreview>(`/incidents/incidents/${iid}/certin-report`)).data,
  saveFields: async (iid: string, fields: Record<string, string>) =>
    (await http.put<FormPreview>(`/incidents/incidents/${iid}/certin-report/fields`, { fields })).data,
  demoFill: async (iid: string) =>
    (await http.post<FormPreview>(`/incidents/incidents/${iid}/certin-report/demo-fill`)).data,
  generate: async (iid: string) => (await http.post<{ pdf_sha256: string }>(`/incidents/incidents/${iid}/certin-report`)).data,
  versions: async (iid: string) => (await http.get<ReportVersion[]>(`/incidents/incidents/${iid}/certin-report/versions`)).data,
  pdf: async (iid: string, version: number) =>
    (await http.get<Blob>(`/incidents/incidents/${iid}/certin-report/${version}.pdf`, { responseType: 'blob' })).data,
};
