import { Request, Response } from 'express';
import { AuthService } from '../services/auth.service';
import { asyncHandler } from '../middlewares/error.middleware';

// Controller: thin layer — only HTTP concerns (parse req, send res)
// Business logic stays in AuthService
const authService = new AuthService();

const REFRESH_COOKIE_OPTIONS = {
  httpOnly: true,       // not accessible via JS
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict' as const,
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days in ms
};

export const register = asyncHandler(async (req: Request, res: Response) => {
  const result = await authService.register(req.body);

  res.cookie('refreshToken', result.tokens.refreshToken, REFRESH_COOKIE_OPTIONS);

  res.status(201).json({
    success: true,
    data: {
      user: result.user,
      accessToken: result.tokens.accessToken,
    },
  });
});

export const login = asyncHandler(async (req: Request, res: Response) => {
  const result = await authService.login(req.body);

  res.cookie('refreshToken', result.tokens.refreshToken, REFRESH_COOKIE_OPTIONS);

  res.status(200).json({
    success: true,
    data: {
      user: result.user,
      accessToken: result.tokens.accessToken,
    },
  });
});

export const refresh = asyncHandler(async (req: Request, res: Response) => {
  // Prefer cookie, fall back to body (for mobile clients)
  const token: string = req.cookies?.refreshToken ?? req.body?.refreshToken;

  if (!token) {
    res.status(401).json({ success: false, message: 'Refresh token required' });
    return;
  }

  const tokens = await authService.refresh(token);

  res.cookie('refreshToken', tokens.refreshToken, REFRESH_COOKIE_OPTIONS);

  res.status(200).json({
    success: true,
    data: { accessToken: tokens.accessToken },
  });
});

export const logout = asyncHandler(async (req: Request, res: Response) => {
  const token: string = req.cookies?.refreshToken ?? req.body?.refreshToken;

  if (token) {
    await authService.logout(token);
  }

  res.clearCookie('refreshToken');
  res.status(200).json({ success: true, message: 'Logged out' });
});

export const logoutAll = asyncHandler(async (req: Request, res: Response) => {
  await authService.logoutAll(req.user!.sub);
  res.clearCookie('refreshToken');
  res.status(200).json({ success: true, message: 'Logged out from all devices' });
});

export const me = asyncHandler(async (req: Request, res: Response) => {
  const user = await authService.me(req.user!.sub);
  res.status(200).json({ success: true, data: { user } });
});
