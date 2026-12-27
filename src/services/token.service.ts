import jwt from 'jsonwebtoken';
import { env } from '../config/env';
import type { JwtPayload, TokenPair, UserRole } from '../types/auth.types';
import { RefreshTokenRepository } from '../repositories/refresh-token.repository';
import { UnauthorizedError } from '../utils/errors';

// Single Responsibility: this class only deals with token lifecycle
export class TokenService {
  private readonly refreshTokenRepo: RefreshTokenRepository;

  constructor() {
    this.refreshTokenRepo = new RefreshTokenRepository();
  }

  generateAccessToken(payload: { sub: string; email: string; role: UserRole }): string {
    return jwt.sign(payload, env.jwt.accessSecret, {
      expiresIn: env.jwt.accessExpiresIn,
    } as jwt.SignOptions);
  }

  async generateRefreshToken(userId: string): Promise<string> {
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 7); // 7 days

    const token = jwt.sign({ sub: userId }, env.jwt.refreshSecret, {
      expiresIn: env.jwt.refreshExpiresIn,
    } as jwt.SignOptions);

    await this.refreshTokenRepo.create({ token, userId, expiresAt });
    return token;
  }

  async generateTokenPair(payload: {
    sub: string;
    email: string;
    role: UserRole;
  }): Promise<TokenPair> {
    const [accessToken, refreshToken] = await Promise.all([
      this.generateAccessToken(payload),
      this.generateRefreshToken(payload.sub),
    ]);
    return { accessToken, refreshToken };
  }

  verifyAccessToken(token: string): JwtPayload {
    try {
      return jwt.verify(token, env.jwt.accessSecret) as JwtPayload;
    } catch {
      throw new UnauthorizedError('Invalid or expired access token');
    }
  }

  async verifyRefreshToken(token: string): Promise<{ userId: string }> {
    try {
      const decoded = jwt.verify(token, env.jwt.refreshSecret) as { sub: string };
      const stored = await this.refreshTokenRepo.findByToken(token);

      if (!stored || stored.revoked || stored.expiresAt < new Date()) {
        throw new UnauthorizedError('Refresh token is invalid or expired');
      }

      return { userId: decoded.sub };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
      throw new UnauthorizedError('Invalid refresh token');
    }
  }

  async revokeRefreshToken(token: string): Promise<void> {
    await this.refreshTokenRepo.revoke(token);
  }

  async revokeAllUserTokens(userId: string): Promise<void> {
    await this.refreshTokenRepo.revokeAllForUser(userId);
  }
}
