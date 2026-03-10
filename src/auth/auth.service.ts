import { Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { JwtService } from '@nestjs/jwt';
import * as argon2 from 'argon2';

@Injectable()
export class AuthService {
  constructor(
    private prisma: PrismaService,
    private jwt: JwtService,
  ) {}

  async register(data: any) {
    const hash = await argon2.hash(data.password);

    const user = await this.prisma.user.create({
      data: {
        email: data.email,
        password: hash,
      },
    });

    const tokens = await this.getTokens(user.id, user.email);

    return tokens;
  }

  async getTokens(userId: number, email: string) {
    const accessToken = await this.jwt.signAsync({
      sub: userId,
      email,
    });

    const refreshToken = await this.jwt.signAsync(
      {
        sub: userId,
        email,
      },
      {
        secret: process.env.JWT_REFRESH_SECRET,
        expiresIn: '7d',
      },
    );

    return {
      accessToken,
      refreshToken,
    };
  }
}
