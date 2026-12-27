import { RefreshTokenModel, IRefreshToken } from '../models/refresh-token.model';

export class RefreshTokenRepository {
  async create(data: {
    token: string;
    userId: string;
    expiresAt: Date;
  }): Promise<IRefreshToken> {
    const doc = new RefreshTokenModel(data);
    return doc.save();
  }

  async findByToken(token: string): Promise<IRefreshToken | null> {
    return RefreshTokenModel.findOne({ token, revoked: false }).exec();
  }

  async revoke(token: string): Promise<void> {
    await RefreshTokenModel.updateOne({ token }, { revoked: true });
  }

  async revokeAllForUser(userId: string): Promise<void> {
    await RefreshTokenModel.updateMany({ userId }, { revoked: true });
  }
}
