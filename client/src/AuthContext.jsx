import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "./api.js";

const AuthContext = createContext({ user: null, loading: true, premium: false, refreshPremium: async () => {} });

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [premium, setPremium] = useState(false);

  const refreshPremium = useCallback(async () => {
    try {
      const data = await api.subscription();
      setPremium(Boolean(data?.premium));
      return Boolean(data?.premium);
    } catch {
      setPremium(false);
      return false;
    }
  }, []);

  const refresh = useCallback(async () => {
    try {
      const data = await api.me();
      setUser(data.user);
      if (data.user) refreshPremium();
      return data.user;
    } catch {
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, [refreshPremium]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const login = useCallback(async (payload) => {
    const data = await api.login(payload);
    if (!data?.user) throw new Error("Unexpected login response from server.");
    setUser(data.user);
    return data.user;
  }, []);

  const googleLogin = useCallback(async (credential) => {
    const data = await api.googleLogin(credential);
    if (!data?.user) throw new Error("Unexpected Google sign-in response from server.");
    setUser(data.user);
    return data.user;
  }, []);

  const register = useCallback(async (payload) => {
    const data = await api.register(payload);
    if (!data?.user) throw new Error("Unexpected registration response from server.");
    setUser(data.user);
    return data.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setPremium(false);
    }
  }, []);

  return (
    <AuthContext.Provider value={{ user, loading, premium, login, googleLogin, register, logout, refresh, refreshPremium }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
