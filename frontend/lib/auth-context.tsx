import { createContext, useContext, type ReactNode } from "react";

export type Analyst = {
  id: number;
  email: string;
  full_name: string;
  is_admin: boolean;
  mobile_number: string;
  account_type: "student" | "professional";
  academic_session: string;
  institution: string;
  department: string;
  course: string;
  study_year: string;
  has_student_id_document: boolean;
  employer: string;
  job_title: string;
  employment_type: string;
  employee_id: string;
  is_verified: boolean;
  created_at: string | null;
};

export type AuthContextValue = {
  user: Analyst | null;
  setUser: (user: Analyst | null) => void;
  serviceError: string;
  isAdmin: boolean;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({
  value,
  children,
}: {
  value: AuthContextValue;
  children: ReactNode;
}) {
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const auth = useContext(AuthContext);
  if (!auth) {
    throw new Error("useAuth must be used within the application");
  }
  return auth;
}
