import bcrypt from 'bcryptjs';
import { env } from '../config/env';
import { UserRepository } from '../repositories/user.repository';
import { TokenService } from './token.service';
import { ConflictError, UnauthorizedError } from '../utils/errors';
import type {
  RegisterInput,
  LoginInput,
  AuthResponse,
  TokenPair,
} from '../types/auth.types';

// Open/Closed: extend via new services, not by changing this class
export class AuthService {
  private readonly userRepo: UserRepository;
  private readonly tokenService: TokenService;

  constructor() {
    this.userRepo = new UserRepository();
    this.tokenService = new TokenService();
  }

  async register(input: RegisterInput): Promise<AuthResponse> {
    const exists = await this.userRepo.existsByEmail(input.email);
    if (exists) {
      throw new ConflictError('An account with this email already exists');
    }

    const passwordHash = await bcrypt.hash(input.password, env.bcryptRounds);

    const user = await this.userRepo.create({
      email: input.email,
      passwordHash,
      firstName: input.firstName,
      lastName: input.lastName,
    });

    const tokens = await this.tokenService.generateTokenPair({
      sub: user._id.toString(),
      email: user.email,
      role: user.role,
    });

    return {
      user: {
        id: user._id.toString(),
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        role: user.role,
      },
      tokens,
    };
  }

  async login(input: LoginInput): Promise<AuthResponse> {
    const user = await this.userRepo.findByEmail(input.email, true);

    // Constant-time comparison: same error for "not found" and "wrong password"
    if (!user) {
      await bcrypt.compare(input.password, '$2a$12$dummyhashtopreventtimingattacks00000000000000000');
      throw new UnauthorizedError('Invalid email or password');
    }

    const isPasswordValid = await bcrypt.compare(input.password, user.passwordHash);
    if (!isPasswordValid) {
      throw new UnauthorizedError('Invalid email or password');
    }

    if (!user.isActive) {
      throw new UnauthorizedError('Account is deactivated');
    }

    const tokens = await this.tokenService.generateTokenPair({
      sub: user._id.toString(),
      email: user.email,
      role: user.role,
    });

    return {
      user: {
        id: user._id.toString(),
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        role: user.role,
      },
      tokens,
    };
  }

  async refresh(refreshToken: string): Promise<TokenPair> {
    const { userId } = await this.tokenService.verifyRefreshToken(refreshToken);

    const user = await this.userRepo.findById(userId);
    if (!user || !user.isActive) {
      throw new UnauthorizedError('User not found or deactivated');
    }

    // Rotate: revoke old, issue new
    await this.tokenService.revokeRefreshToken(refreshToken);

    return this.tokenService.generateTokenPair({
      sub: user._id.toString(),
      email: user.email,
      role: user.role,
    });
  }

  async logout(refreshToken: string): Promise<void> {
    await this.tokenService.revokeRefreshToken(refreshToken);
  }

  async logoutAll(userId: string): Promise<void> {
    await this.tokenService.revokeAllUserTokens(userId);
  }

  async me(userId: string): Promise<AuthResponse['user']> {
    const user = await this.userRepo.findById(userId);
    if (!user) throw new UnauthorizedError('User not found');

    return {
      id: user._id.toString(),
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      role: user.role,
    };
  }
}
